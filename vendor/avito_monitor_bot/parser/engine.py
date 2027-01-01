from __future__ import annotations

import asyncio
import inspect
import json
import logging
import random
import re
import unicodedata

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Callable
from urllib.parse import urlparse, urljoin, unquote
from zoneinfo import ZoneInfo

from camoucat.async_api import AsyncCamoucat
from bs4 import BeautifulSoup
from bs4.element import Tag

from .clear_url import clear_avito_url


log = logging.getLogger(__name__)

MOSCOW_TZ = ZoneInfo("Europe/Moscow")


# Маркеры исключений, означающих "target/context/browser мёртв".
_TARGET_CLOSED_MARKERS = (
    "TargetClosed",
    "TargetCrashed",
    "BrowserClosed",
    "ConnectionClosed",
)

# Текстовые маркеры: Playwright/Camoucat иногда бросают generic Error
# с сообщением "Target page, context or browser has been closed".
_TARGET_CLOSED_MESSAGE_MARKERS = (
    "target closed",
    "target page, context or browser has been closed",
    "target crashed",
    "browser has been closed",
    "connection closed",
)

# [PATCH 3] Сессионные cookies Avito, привязанные к IP/сессии.
# После ротации IP они невалидны → 429 на первом же запросе.
_STALE_COOKIE_NAMES = frozenset({
    "cssid", "cssid_exp",
    "pow_challenge", "pow_solved",
    "_avisc", "srv_id",
    "luri", "sx", "csprefid",
})

# [PATCH 7] Маркеры антибот-страницы, отданной с HTTP 200.
_PROTECTION_HTML_MARKERS = (
    "firewallcaptcha",
    "firewallpow",
    "pow_challenge",
    "проверка безопасности",
    "доступ ограничен",
    "подтвердите, что вы не робот",
)

# [PATCH A] Какие cookies означают "свежая сессия получена от Avito".
_FRESH_SESSION_COOKIE_NAMES = frozenset({
    "cssid", "pow_solved", "_avisc",
})


class RateLimitedDuringEnrich(RuntimeError):
    """Сигнал monitor.py: enrich прерван из-за серии HTTP 429.

    Monitor должен выставить cycle_restricted=True и уйти
    в RATE_LIMIT_PAUSE, а не продолжать жечь IP.
    """

    def __init__(self, status: int):
        self.status = status
        super().__init__(f"rate limited during enrich (HTTP {status})")


@dataclass(frozen=True)
class ParserTimeouts:
    """Все таймауты и лимиты parser'а.

    Задаются в monitor.py через ParserTimeouts и передаются
    в AvitoParser. Менять только там.
    """

    # get_page_html (список)
    list_goto_timeout_ms: int = 90_000
    list_selector_timeout_ms: int = 10_000
    list_fallback_wait_ms: int = 1_500

    # _fetch_published_at_from_item (карточка)
    item_goto_timeout_ms: int = 30_000
    item_max_retries: int = 1
    item_base_delay_sec: float = 2.0
    item_backoff_jitter_sec: float = 1.5

    # enrich_missing_dates (батч)
    enrich_delay_sec: tuple[float, float] = (1.5, 3.0)
    enrich_max_retries: int = 1
    enrich_budget_sec: float = 720.0
    enrich_max_consecutive_dead: int = 3
    enrich_max_consecutive_429: int = 3
    enrich_penalty_step_sec: float = 5.0
    enrich_penalty_cap_sec: float = 30.0
    enrich_penalty_decay_sec: float = 1.0
    enrich_max_rotations: int = 3
    enrich_rotation_wait_sec: float = 30.0

    # Таймауты жизненного цикла браузера и восстановления сессии.
    browser_start_timeout_sec: float = 60.0
    context_create_timeout_sec: float = 25.0
    page_create_timeout_sec: float = 20.0
    page_route_timeout_sec: float = 10.0
    browser_close_timeout_sec: float = 15.0
    cookie_reload_timeout_sec: float = 30.0
    session_warmup_timeout_sec: float = 150.0


class AvitoParser:
    """
    Автономный парсер Avito на Camoucat.

    Не зависит от Telegram, PostgreSQL и config.config.

    Поддерживает:
    - постоянный browser context;
    - загрузку cookies;
    - извлечение карточек объявлений;
    - извлечение даты публикации published_at;
    - ротацию IP через callback (rotate_ip_callback) при 429;
    - перезапуск браузера + перезагрузку cookies после ротации;
    - [PATCH A] warmup свежей сессии после ротации (получение
      новых cssid/pow_solved/_avisc с нового IP) + сохранение
      свежих cookies через save_cookies_callback.
    """

    def __init__(
        self,
        proxy: str | None = None,
        headless: bool = False,
        timeouts: ParserTimeouts | None = None,
        rotate_ip_callback: Callable[..., Any] | None = None,
        reload_cookies_callback: Callable[..., Any] | None = None,
        save_cookies_callback: Callable[..., Any] | None = None,
    ):
        self.proxy = proxy
        self.headless = headless
        self.timeouts = timeouts or ParserTimeouts()
        self.rotate_ip_callback = rotate_ip_callback
        self.reload_cookies_callback = reload_cookies_callback
        self.save_cookies_callback = save_cookies_callback

        self.browser_manager = None
        self.browser = None
        self.context = None

        self.last_status: int | None = None

        # [PATCH 4] отпечаток cookies для логов monitor'а
        self._monitor_cookies_fingerprint: str | None = None

        # Не допускаем параллельного close/start при одновременных
        # признаках TargetClosed в разных участках парсера.
        self._recovery_lock = asyncio.Lock()

    # ========================================================
    # PROXY
    # ========================================================

    def proxy_config(self) -> dict | None:
        if not self.proxy:
            return None

        proxy_url = self.proxy.strip()

        if "://" not in proxy_url:
            proxy_url = "http://" + proxy_url

        parsed = urlparse(proxy_url)

        if not parsed.hostname or not parsed.port:
            raise ValueError(
                f"Некорректный адрес прокси: {self.proxy}"
            )

        result = {
            "server": (
                f"{parsed.scheme or 'http'}://"
                f"{parsed.hostname}:{parsed.port}"
            )
        }

        if parsed.username:
            result["username"] = unquote(parsed.username)

        if parsed.password:
            result["password"] = unquote(parsed.password)

        return result

    # ========================================================
    # START BROWSER
    # ========================================================

    def _browser_context_alive(self) -> bool:
        """Проверяет одновременно Browser connection и BrowserContext."""
        if self.browser is None or self.context is None:
            return False
        try:
            if self.context.is_closed():
                return False
        except Exception:
            return False
        is_connected = getattr(self.browser, "is_connected", None)
        if callable(is_connected):
            try:
                if not is_connected():
                    return False
            except Exception:
                return False
        return True

    async def start(self) -> None:
        if self._browser_context_alive():
            return

        if (
            self.context is not None
            or self.browser is not None
            or self.browser_manager is not None
        ):
            log.warning(
                "AvitoParser: start() — найдено нездоровое старое состояние; "
                "полностью закрываю его перед новым запуском",
            )
            await self.close()

        log.info("AvitoParser: запускаю Camoucat")
        self.browser_manager = AsyncCamoucat(
            headless=self.headless,
            humanize=True,
            window=(1920, 1080),
            geoip=False,
            proxy=self.proxy_config(),
            locale="ru-RU",
        )

        try:
            self.browser = await asyncio.wait_for(
                self.browser_manager.__aenter__(),
                timeout=self.timeouts.browser_start_timeout_sec,
            )
            self.context = await asyncio.wait_for(
                self.browser.new_context(
                    viewport={"width": 1920, "height": 1080},
                    locale="ru-RU",
                    timezone_id="Europe/Moscow",
                ),
                timeout=self.timeouts.context_create_timeout_sec,
            )
            if not self._browser_context_alive():
                raise RuntimeError(
                    "Camoucat стартовал, но browser/context сразу недоступен"
                )
            log.info("AvitoParser: Camoucat запущен")

        except asyncio.CancelledError:
            await asyncio.shield(self.close())
            raise
        except Exception:
            log.exception("AvitoParser: ошибка запуска браузера")
            await self.close()
            raise

    async def close(self) -> None:
        log.info("AvitoParser: закрываю браузер")

        context = self.context
        manager = self.browser_manager
        self.context = None
        self.browser_manager = None
        self.browser = None

        if context is not None:
            try:
                await asyncio.wait_for(
                    context.close(),
                    timeout=self.timeouts.browser_close_timeout_sec,
                )
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("AvitoParser: ошибка/таймаут закрытия контекста")

        if manager is not None:
            try:
                await asyncio.wait_for(
                    manager.__aexit__(None, None, None),
                    timeout=self.timeouts.browser_close_timeout_sec,
                )
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("AvitoParser: ошибка/таймаут закрытия Camoucat")

        log.info("AvitoParser: браузер закрыт")

    async def _restart_browser(self, reason: str, reload_cookies: bool = True) -> bool:
        """Один контролируемый перезапуск с восстановлением cookies."""
        async with self._recovery_lock:
            log.warning("AvitoParser: перезапуск браузера для восстановления: %s", reason)
            try:
                await self.close()
                await self.start()
                if reload_cookies:
                    await self._reload_cookies()
                if not self._browser_context_alive():
                    raise RuntimeError("browser/context недоступен после restart")
                return True
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("AvitoParser: восстановление браузера не удалось (%s)", reason)
                try:
                    await self.close()
                except Exception:
                    log.exception("AvitoParser: дополнительная ошибка close после failed restart")
                return False

    # ========================================================
    # LOAD COOKIES
    # ========================================================

    async def load_cookies(
        self,
        cookies: list[dict],
    ) -> int:

        if not self.context:
            await self.start()

        if not cookies:
            log.warning("AvitoParser: список cookies пуст")
            return 0

        prepared = []

        for cookie in cookies:
            if not isinstance(cookie, dict):
                continue

            name = cookie.get("name")
            value = cookie.get("value")

            if not name or value is None:
                continue

            item = {
                "name": str(name),
                "value": str(value),
                "domain": cookie.get("domain") or ".avito.ru",
                "path": cookie.get("path") or "/",
                "secure": bool(cookie.get("secure", False)),
                "httpOnly": bool(cookie.get("httpOnly", False)),
            }

            expires = (
                cookie.get("expirationDate")
                or cookie.get("expires")
            )

            if expires is not None:
                try:
                    expires = float(expires)
                    if expires > 0:
                        item["expires"] = expires
                except (TypeError, ValueError):
                    pass

            same_site = str(
                cookie.get("sameSite") or ""
            ).lower()

            if same_site in ("strict", "lax"):
                item["sameSite"] = same_site.capitalize()

            elif same_site in ("none", "no_restriction"):
                item["sameSite"] = "None"
                item["secure"] = True

            prepared.append(item)

        if not prepared:
            log.warning(
                "AvitoParser: нет корректных cookies для загрузки"
            )
            return 0

        await self.context.add_cookies(prepared)

        log.info(
            "AvitoParser: загружено cookies: %d",
            len(prepared),
        )

        return len(prepared)

    # ========================================================
    # [PATCH 3] CLEAN STALE SESSION COOKIES
    # ========================================================

    async def _clear_stale_session_cookies(self) -> int:
        """Удаляет cookies, привязанные к старому IP/сессии.

        После ротации IP cssid/pow_challenge/pow_solved/_avisc становятся
        невалидными: Avito видит их с нового IP и отвечает 429/403.
        Чистим их, чтобы Avito выдал свежие через Set-Cookie.
        """
        if self.context is None:
            return 0

        try:
            cookies = await self.context.cookies()
        except Exception:
            log.exception(
                "AvitoParser: cannot read cookies for cleanup"
            )
            return 0

        stale = [
            c for c in cookies
            if c.get("name") in _STALE_COOKIE_NAMES
        ]
        if not stale:
            return 0

        try:
            await self.context.clear_cookies()

            keep = [
                c for c in cookies
                if c.get("name") not in _STALE_COOKIE_NAMES
            ]
            if keep:
                prepared = []
                for c in keep:
                    item = {
                        "name": c["name"],
                        "value": c["value"],
                        "domain": c.get("domain") or ".avito.ru",
                        "path": c.get("path") or "/",
                        "secure": bool(c.get("secure", False)),
                        "httpOnly": bool(c.get("httpOnly", False)),
                    }
                    if c.get("expires") and c["expires"] > 0:
                        item["expires"] = c["expires"]
                    same_site = c.get("sameSite")
                    if same_site in ("Strict", "Lax", "None"):
                        item["sameSite"] = same_site
                    prepared.append(item)
                if prepared:
                    await self.context.add_cookies(prepared)

            log.info(
                "AvitoParser: cleared %d stale session cookies "
                "(kept %d of %d)",
                len(stale),
                len(cookies) - len(stale),
                len(cookies),
            )
            return len(stale)
        except Exception:
            log.exception(
                "AvitoParser: failed to clear stale cookies"
            )
            return 0

    # ========================================================
    # [PATCH A] WARMUP FRESH SESSION AFTER IP ROTATION
    # ========================================================

    async def _warmup_fresh_session(self) -> bool:
        """Обёртка: получает свежие cookies и при успехе сохраняет их
        в cookies.json через save_cookies_callback.

        Раньше свежие cookies после ротации оставались только в браузере
        и терялись при следующем рестарте. Теперь сохраняются — на
        следующем рестарте _load_cookies подтянет их из файла, а
        _clear_stale_session_cookies не выкинет (они свежие для
        текущего IP).
        """
        success = await self._warmup_fresh_session_inner()
        if success:
            saved = await self._save_fresh_cookies()
            if not saved:
                log.warning(
                    "AvitoParser: свежие session cookies получены, "
                    "но сохранить их в cookies.json не удалось",
                )
            else:
                log.info(
                    "AvitoParser: свежие session cookies сохранены "
                    "в cookies.json после warmup",
                )
        return success

    async def _warmup_fresh_session_inner(self) -> bool:
        """Получает свежие session cookies; при TargetClosed делает один restart/retry."""
        async def _has_fresh_session() -> bool:
            try:
                cookies = await asyncio.wait_for(
                    self.context.cookies(),
                    timeout=self.timeouts.cookie_reload_timeout_sec,
                )
            except Exception:
                return False
            names = {c.get("name") for c in cookies}
            return bool(names & _FRESH_SESSION_COOKIE_NAMES)

        for attempt in range(2):
            page = await self._new_enrich_page()
            if page is None:
                if attempt == 0 and await self._restart_browser(
                    "warmup: не удалось создать page", reload_cookies=True
                ):
                    continue
                return False

            async def _warmup_page() -> bool:
                await page.goto(
                    "https://www.avito.ru/",
                    wait_until="domcontentloaded",
                    timeout=self.timeouts.list_goto_timeout_ms,
                )
                for i in range(15):
                    if await _has_fresh_session():
                        log.info(
                            "AvitoParser: warmup — свежие session cookies "
                            "получены с главной за %d с",
                            i + 1,
                        )
                        return True
                    await page.wait_for_timeout(1000)

                log.warning(
                    "AvitoParser: warmup — главная не дала session cookies, "
                    "пробую листинг",
                )
                await page.goto(
                    "https://www.avito.ru/all/odezhda_obuv_aksessuary?q=test&s=104",
                    wait_until="domcontentloaded",
                    timeout=self.timeouts.list_goto_timeout_ms,
                )
                for i in range(10):
                    if await _has_fresh_session():
                        log.info(
                            "AvitoParser: warmup — свежие session cookies "
                            "получены с листинга за %d с",
                            i + 1,
                        )
                        return True
                    await page.wait_for_timeout(1000)

                cookies = await asyncio.wait_for(
                    self.context.cookies(),
                    timeout=self.timeouts.cookie_reload_timeout_sec,
                )
                names = sorted({c.get("name") for c in cookies})
                log.warning(
                    "AvitoParser: warmup — session cookies не получены. "
                    "Есть (%d): %s",
                    len(cookies),
                    names,
                )
                return False

            try:
                # _new_enrich_page мог восстановить browser/context и перечитать
                # старые cookies.json; очищаем IP-bound cookies в текущем context
                # перед warmup, чтобы не принять старую сессию за свежую.
                await asyncio.wait_for(
                    self._clear_stale_session_cookies(),
                    timeout=self.timeouts.cookie_reload_timeout_sec,
                )
                return await asyncio.wait_for(
                    _warmup_page(),
                    timeout=self.timeouts.session_warmup_timeout_sec,
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                recoverable = (
                    self._is_target_closed_error(exc)
                    or isinstance(exc, (asyncio.TimeoutError, TimeoutError))
                )
                if attempt == 0 and recoverable:
                    log.warning(
                        "AvitoParser: warmup получил закрытый target/timeout — "
                        "перезапускаю браузер и повторяю один раз",
                    )
                    if await self._restart_browser(
                        "warmup TargetClosed/timeout", reload_cookies=True
                    ):
                        continue
                log.exception("AvitoParser: warmup fresh session failed")
                return False
            finally:
                try:
                    await page.close()
                except Exception:
                    pass

        return False

    # ========================================================
    # RESOURCE BLOCKER (shared)
    # ========================================================

    @staticmethod
    async def _block_heavy_resources(route):
        resource_type = route.request.resource_type

        if resource_type in ("image", "media", "font"):
            await route.abort()
            return

        request_url = route.request.url.lower()

        heavy_domains = (
            "mc.yandex.ru",
            "google-analytics.com",
            "yandex.ru/clck",
            "top-fwz1.mail.ru",
        )

        if any(d in request_url for d in heavy_domains):
            await route.abort()
            return

        await route.continue_()

    # ========================================================
    # TARGET CLOSED HELPERS
    # ========================================================

    @staticmethod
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

    @staticmethod
    def _is_navigation_timeout_error(exc: BaseException) -> bool:
        """True только для таймаута Playwright именно на Page.goto."""
        message = str(exc).lower()
        return (
            "page.goto" in message
            and "timeout" in message
            and ("exceeded" in message or "timed out" in message)
        )

    @staticmethod
    def _is_page_alive(page) -> bool:
        if page is None:
            return False
        try:
            return not page.is_closed()
        except Exception:
            return False

    # [PATCH 7] HTML отдан HTTP 200, но это антибот-страница.
    @staticmethod
    def _is_protection_html(html: str | None) -> bool:
        if not html:
            return False
        text = html.lower()
        return any(
            marker in text
            for marker in _PROTECTION_HTML_MARKERS
        )

    async def _new_enrich_page(self):
        """Создаёт page в проверенном живом контексте с таймаутом настройки route."""
        page = await self._ensure_live_page()
        if page is None:
            return None
        try:
            await asyncio.wait_for(
                page.route("**/*", self._block_heavy_resources),
                timeout=self.timeouts.page_route_timeout_sec,
            )
            return page
        except asyncio.CancelledError:
            try:
                await page.close()
            except Exception:
                pass
            raise
        except Exception:
            log.exception("AvitoParser: cannot configure enrich page")
            try:
                await page.close()
            except Exception:
                pass
            return None

    # ========================================================
    # TARGET CLOSED RECOVERY
    # ========================================================

    async def _ensure_live_page(self):
        """Создаёт страницу; при мёртвом Browser/Context перезапускает браузер один раз."""
        for attempt in range(2):
            if not self._browser_context_alive():
                ok = await self._restart_browser(
                    "browser/context отсутствует или закрыт",
                    reload_cookies=True,
                )
                if not ok:
                    return None

            try:
                return await asyncio.wait_for(
                    self.context.new_page(),
                    timeout=self.timeouts.page_create_timeout_sec,
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                recoverable = (
                    self._is_target_closed_error(exc)
                    or isinstance(exc, (asyncio.TimeoutError, TimeoutError))
                )
                if attempt == 0 and recoverable:
                    log.warning(
                        "AvitoParser: new_page не удался (%s) — "
                        "перезапускаю браузер и повторяю",
                        type(exc).__name__,
                    )
                    if await self._restart_browser(
                        "new_page: target закрыт или timeout",
                        reload_cookies=True,
                    ):
                        continue
                if self._is_target_closed_error(exc):
                    log.error("AvitoParser: new_page не удался даже после восстановления")
                    return None
                if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
                    log.error("AvitoParser: timeout создания новой page")
                    return None
                raise
        return None

    async def _recreate_page_or_browser(self):
        """Сначала пробует новую page, затем при необходимости перезапускает Browser и cookies."""
        page = await self._new_enrich_page()
        if page is not None:
            return page

        log.warning("AvitoParser: не удалось создать enrich page — перезапускаю browser/context")
        if not await self._restart_browser(
            "recreate enrich page", reload_cookies=True
        ):
            return None
        return await self._new_enrich_page()

    # ========================================================
    # IP ROTATION + COOKIES RELOAD
    # ========================================================

    async def _try_rotate_ip(
        self, search_id: int | None = None
    ) -> bool:
        """Вызывает rotate_ip_callback (передан monitor'ом).

        Возвращает True, если ротация прошла успешно.
        Никогда не бросает наружу.
        [PATCH 3] После успешной ротации чистит stale cookies.
        """
        if self.rotate_ip_callback is None:
            return False

        try:
            result = self.rotate_ip_callback(
                search_id=search_id
            )
            if inspect.isawaitable(result):
                result = await result
            rotated = bool(result)
            if rotated:
                # Пытаемся удалить cookies старой сессии сразу. Если старый
                # context уже умер, не теряем факт успешной ротации: полная
                # очистка будет повторена после restart в recovery flow.
                try:
                    await asyncio.wait_for(
                        self._clear_stale_session_cookies(),
                        timeout=self.timeouts.cookie_reload_timeout_sec,
                    )
                except asyncio.CancelledError:
                    raise
                except Exception:
                    log.exception(
                        "AvitoParser: stale-cookie cleanup failed after rotation; "
                        "повторю очистку после restart",
                    )
            return rotated
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception(
                "AvitoParser: rotate_ip_callback failed"
            )
            return False

    async def _reload_cookies(self) -> int:
        """Перезагружает cookies в текущий context через callback monitor'а."""
        if (
            self.reload_cookies_callback is None
            or self.context is None
        ):
            return 0

        try:
            result = self.reload_cookies_callback(self)
            if inspect.isawaitable(result):
                result = await asyncio.wait_for(
                    result,
                    timeout=self.timeouts.cookie_reload_timeout_sec,
                )
            return int(result or 0)
        except Exception:
            log.exception(
                "AvitoParser: reload cookies failed"
            )
            return 0

    async def _save_fresh_cookies(self) -> bool:
        """Сохраняет cookies текущей сессии через callback monitor'а."""
        if self.save_cookies_callback is None or self.context is None:
            return False
        try:
            result = self.save_cookies_callback(self)
            if inspect.isawaitable(result):
                result = await asyncio.wait_for(
                    result,
                    timeout=self.timeouts.cookie_reload_timeout_sec,
                )
            return bool(result)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("AvitoParser: save fresh cookies failed")
            return False

    # ========================================================
    # GET PAGE HTML
    # ========================================================

    # [PATCH 6] 1 ретрай на 429 листинга с backoff 3-5 с.
    # [PATCH GET_PAGE_HTML] Используем _ensure_live_page: если
    # context мёртв или new_page падает TargetClosedError — браузер
    # перезапускается, cookies перезагружаются, new_page повторяется.
    async def get_page_html(
        self,
        url: str,
        max_429_retries: int = 1,
    ) -> str | None:
        self.last_status = None
        t = self.timeouts
        clean_url = clear_avito_url(url)

        # Отдельный recovery retry нужен именно для закрытого Target/Page/Browser.
        # HTTP 403/429/439 по-прежнему возвращаются вызывающему коду без обхода.
        for recovery_attempt in range(2):
            page = await self._ensure_live_page()
            if page is None:
                log.error(
                    "AvitoParser: get_page_html — cannot create live page | %s",
                    clean_url,
                )
                return None

            try:
                await asyncio.wait_for(
                    page.route("**/*", self._block_heavy_resources),
                    timeout=t.page_route_timeout_sec,
                )

                for attempt in range(max_429_retries + 1):
                    response = await page.goto(
                        clean_url,
                        wait_until="domcontentloaded",
                        timeout=t.list_goto_timeout_ms,
                    )
                    if response:
                        self.last_status = response.status

                    log.info(
                        "AvitoParser: HTTP %s | %s (attempt %d/%d)",
                        self.last_status,
                        page.url,
                        attempt + 1,
                        max_429_retries + 1,
                    )

                    if self.last_status in (403, 429, 439):
                        if attempt < max_429_retries:
                            delay = 3.0 + random.uniform(0, 2.0)
                            log.warning(
                                "AvitoParser: HTTP %s — retry in %.1fs "
                                "(attempt %d/%d)",
                                self.last_status,
                                delay,
                                attempt + 1,
                                max_429_retries + 1,
                            )
                            await asyncio.sleep(delay)
                            continue
                        break
                    break

                if self.last_status not in (403, 429, 439):
                    try:
                        await page.wait_for_selector(
                            'div[data-marker="item"]',
                            timeout=t.list_selector_timeout_ms,
                        )
                    except Exception:
                        # Если закрылась сама page, следующий wait_for_timeout
                        # даст TargetClosed и попадёт в recovery ниже.
                        await page.wait_for_timeout(t.list_fallback_wait_ms)

                title = await page.title()
                log.info("AvitoParser: заголовок страницы: %s", title)
                return await page.content()

            except asyncio.CancelledError:
                raise
            except Exception as exc:
                # Таймаут навигации — не признак мёртвого браузера.
                # Закрываем только зависшую page в finally, создаём новую
                # и повторяем goto один раз после короткой паузы.
                if (
                    recovery_attempt == 0
                    and self._is_navigation_timeout_error(exc)
                ):
                    delay = 4.0 + random.uniform(0.0, 2.0)
                    log.warning(
                        "AvitoParser: Page.goto превысил таймаут %d мс; "
                        "повторяю загрузку на новой page через %.1f сек | %s",
                        t.list_goto_timeout_ms,
                        delay,
                        clean_url,
                    )
                    self.last_status = None
                    await asyncio.sleep(delay)
                    continue

                if recovery_attempt == 0 and self._is_target_closed_error(exc):
                    log.warning(
                        "AvitoParser: TargetClosed при загрузке списка — "
                        "перезапускаю browser/context, перезагружаю cookies и "
                        "повторяю загрузку один раз | %s",
                        clean_url,
                    )
                    self.last_status = None
                    if await self._restart_browser(
                        "get_page_html TargetClosed", reload_cookies=True
                    ):
                        continue

                if self._is_navigation_timeout_error(exc):
                    log.warning(
                        "AvitoParser: повторная загрузка списка тоже не уложилась "
                        "в таймаут %d мс; страница пропущена до следующего цикла | %s",
                        t.list_goto_timeout_ms,
                        clean_url,
                    )
                else:
                    log.exception(
                        "AvitoParser: ошибка загрузки страницы %s",
                        clean_url,
                    )
                return None
            finally:
                try:
                    await page.close()
                except Exception:
                    pass

        return None

    # ========================================================
    # TEXT CLEANING
    # ========================================================

    @staticmethod
    def clean_text(
        text: str | None,
        max_length: int | None = None,
    ) -> str | None:

        if not text:
            return None

        normalized = unicodedata.normalize(
            "NFKD",
            text,
        )

        normalized = " ".join(normalized.split())

        if max_length is None or len(normalized) <= max_length:
            return normalized

        shortened = normalized[:max_length].rsplit(" ", 1)[0]

        return f"{shortened}..."

    # ========================================================
    # PRICE PARSING
    # ========================================================

    @staticmethod
    def _parse_price(value: Any) -> int | None:
        if value is None:
            return None

        try:
            return int(value)
        except (ValueError, TypeError):
            digits = re.sub(r"\D", "", str(value))

            return int(digits) if digits else None

    # ========================================================
    # DATE PARSING
    # ========================================================

    @staticmethod
    def _now() -> datetime:
        return datetime.now(MOSCOW_TZ)

    @staticmethod
    def _normalize_date(
        value: datetime,
    ) -> datetime:

        if value.tzinfo is None:
            return value.replace(tzinfo=MOSCOW_TZ)

        return value.astimezone(MOSCOW_TZ)

    @classmethod
    def _parse_datetime_value(
        cls,
        value: str | None,
    ) -> datetime | None:
        """
        Разбирает ISO-дату и Unix timestamp.
        """

        if not value:
            return None

        value = str(value).strip()

        # Unix timestamp.
        if re.fullmatch(r"\d{10,13}", value):
            try:
                timestamp = int(value)

                if len(value) == 13:
                    timestamp = timestamp / 1000

                return datetime.fromtimestamp(
                    timestamp,
                    tz=MOSCOW_TZ,
                )
            except (ValueError, OSError, OverflowError):
                return None

        # ISO 8601.
        try:
            parsed = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )

            return cls._normalize_date(parsed)

        except ValueError:
            pass

        # Дополнительные форматы.
        formats = (
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M",
            "%d.%m.%Y %H:%M",
            "%d.%m.%Y",
        )

        for fmt in formats:
            try:
                parsed = datetime.strptime(value, fmt)

                return parsed.replace(tzinfo=MOSCOW_TZ)

            except ValueError:
                continue

        return None

    @classmethod
    def _parse_russian_date(
        cls,
        value: str | None,
    ) -> datetime | None:
        """
        Разбирает русские относительные и календарные даты.
        """

        if not value:
            return None

        text = " ".join(str(value).lower().split())
        text = text.replace(",", " ")

        now = cls._now()

        # Сегодня.
        if "сегодня" in text:
            match = re.search(
                r"(\d{1,2}):(\d{2})",
                text,
            )

            if match:
                hour, minute = map(int, match.groups())

                try:
                    return now.replace(
                        hour=hour,
                        minute=minute,
                        second=0,
                        microsecond=0,
                    )
                except ValueError:
                    return None

            return now.replace(
                hour=0,
                minute=0,
                second=0,
                microsecond=0,
            )

        # Вчера.
        if "вчера" in text:
            yesterday = now - timedelta(days=1)

            match = re.search(
                r"(\d{1,2}):(\d{2})",
                text,
            )

            if match:
                hour, minute = map(int, match.groups())

                try:
                    return yesterday.replace(
                        hour=hour,
                        minute=minute,
                        second=0,
                        microsecond=0,
                    )
                except ValueError:
                    return None

            return yesterday.replace(
                hour=0,
                minute=0,
                second=0,
                microsecond=0,
            )

        # Только что.
        if "только что" in text:
            return now

        # Голое время HH:MM — Avito так пишет дату сегодняшних
        # объявлений в data-marker="item-date".
        time_only = re.fullmatch(
            r"\s*(\d{1,2}):(\d{2})\s*",
            text,
        )

        if time_only:
            hour, minute = map(int, time_only.groups())

            try:
                result = now.replace(
                    hour=hour,
                    minute=minute,
                    second=0,
                    microsecond=0,
                )
            except ValueError:
                return None

            # Время «из будущего» — это вчера (переход через полночь).
            if result > now:
                return None

            return result

        # Относительные форматы.
        relative_patterns = (
            (
                r"(\d+)\s*(?:минуту|минуты|минут|мин\.)\s*назад",
                "minutes",
            ),
            (
                r"(\d+)\s*(?:час|часа|часов)\s*назад",
                "hours",
            ),
            (
                r"(\d+)\s*(?:день|дня|дней)\s*назад",
                "days",
            ),
            (
                r"(\d+)\s*(?:неделю|недели|недель)\s*назад",
                "weeks",
            ),
            (
                r"(\d+)\s*(?:месяц|месяца|месяцев)\s*назад",
                "months",
            ),
        )

        for pattern, unit in relative_patterns:
            match = re.search(pattern, text)

            if match:
                amount = int(match.group(1))

                if unit == "minutes":
                    return now - timedelta(minutes=amount)

                if unit == "hours":
                    return now - timedelta(hours=amount)

                if unit == "days":
                    return now - timedelta(days=amount)

                if unit == "weeks":
                    return now - timedelta(weeks=amount)

                if unit == "months":
                    return now - timedelta(days=amount * 30)

        if re.search(r"\bчас назад\b", text):
            return now - timedelta(hours=1)

        # "N день" / "N дня" / "N дней" без слова "назад".
        bare_days = re.fullmatch(
            r"\s*(\d+)\s*(?:день|дня|дней)\s*",
            text,
        )

        if bare_days:
            return now - timedelta(days=int(bare_days.group(1)))

        # Дни недели — Avito пишет "В понедельник", "Во вторник"
        # для объявлений на этой неделе.
        weekdays = {
            "понедельник": 0,
            "вторник": 1,
            "среда": 2,
            "среду": 2,
            "четверг": 3,
            "пятница": 4,
            "пятницу": 4,
            "суббота": 5,
            "субботу": 5,
            "воскресенье": 6,
        }

        for name, weekday in weekdays.items():
            if re.search(rf"\b{name}\b", text):
                days_back = (now.weekday() - weekday) % 7

                if days_back == 0:
                    days_back = 7

                return (
                    now - timedelta(days=days_back)
                ).replace(
                    hour=0,
                    minute=0,
                    second=0,
                    microsecond=0,
                )

        # Даты в виде 20.12.2026 или 20.12.
        numeric_date = re.search(
            r"\b(\d{1,2})\.(\d{1,2})(?:\.(\d{2,4}))?\b",
            text,
        )

        if numeric_date:
            day = int(numeric_date.group(1))
            month = int(numeric_date.group(2))
            year_text = numeric_date.group(3)

            year = int(year_text) if year_text else now.year

            if year < 100:
                year += 2000

            hour = 0
            minute = 0

            time_match = re.search(
                r"(\d{1,2}):(\d{2})",
                text,
            )

            if time_match:
                hour, minute = map(int, time_match.groups())

            try:
                return datetime(
                    year,
                    month,
                    day,
                    hour,
                    minute,
                    tzinfo=MOSCOW_TZ,
                )
            except ValueError:
                return None

        # Названия месяцев.
        months = {
            "января": 1,
            "февраля": 2,
            "марта": 3,
            "апреля": 4,
            "мая": 5,
            "июня": 6,
            "июля": 7,
            "августа": 8,
            "сентября": 9,
            "октября": 10,
            "ноября": 11,
            "декабря": 12,
        }

        month_pattern = (
            r"\b(\d{1,2})\s+"
            r"(января|февраля|марта|апреля|мая|июня|"
            r"июля|августа|сентября|октября|ноября|декабря)"
            r"(?:\s+(\d{4}))?"
        )

        month_match = re.search(
            month_pattern,
            text,
        )

        if month_match:
            day = int(month_match.group(1))
            month = months[month_match.group(2)]

            year_text = month_match.group(3)
            year = int(year_text) if year_text else now.year

            hour = 0
            minute = 0

            time_match = re.search(
                r"(\d{1,2}):(\d{2})",
                text,
            )

            if time_match:
                hour, minute = map(int, time_match.groups())

            try:
                result = datetime(
                    year,
                    month,
                    day,
                    hour,
                    minute,
                    tzinfo=MOSCOW_TZ,
                )

                if not year_text and result > now:
                    result = result.replace(year=year - 1)

                return result

            except ValueError:
                return None

        return None

    @classmethod
    def _extract_date_from_tag(
        cls,
        tag: Tag,
    ) -> datetime | None:
        """
        Пробует извлечь дату из одного HTML-элемента.
        """

        attributes = (
            "datetime",
            "content",
            "data-time",
            "data-timestamp",
            "data-date",
            "data-published-at",
            "title",
        )

        for attribute in attributes:
            value = tag.get(attribute)

            if value:
                parsed = cls._parse_datetime_value(
                    str(value)
                )

                if parsed:
                    return parsed

                parsed = cls._parse_russian_date(
                    str(value)
                )

                if parsed:
                    return parsed

        text = tag.get_text(
            " ",
            strip=True,
        )

        if text:
            parsed = cls._parse_datetime_value(text)

            if parsed:
                return parsed

            parsed = cls._parse_russian_date(text)

            if parsed:
                return parsed

        return None

    @classmethod
    def _extract_published_at(
        cls,
        card: Tag,
    ) -> datetime | None:
        """
        Многоступенчатое извлечение даты публикации.

        Порядок:
        1. Специальные data-marker.
        2. time и meta.
        3. JSON-LD.
        4. Атрибуты с датами.
        5. Текстовые элементы с датами.

        Если дата не найдена — возвращает None.
        """

        # ----------------------------------------------------
        # Способ 1. Известные маркеры даты Avito.
        # ----------------------------------------------------

        marker_selectors = (
            '[data-marker="item-date"]',
            '[data-marker="item-dateInfo"]',
            '[data-marker="item-date-info"]',
            '[data-marker="date"]',
        )

        for selector in marker_selectors:
            for tag in card.select(selector):
                result = cls._extract_date_from_tag(tag)

                if result:
                    return result

        # ----------------------------------------------------
        # Способ 2. Стандартные HTML date-теги.
        # ----------------------------------------------------

        for selector in (
            "time[datetime]",
            'meta[itemprop="datePublished"]',
            'meta[property="article:published_time"]',
        ):
            for tag in card.select(selector):
                result = cls._extract_date_from_tag(tag)

                if result:
                    return result

        # ----------------------------------------------------
        # Способ 3. JSON-LD внутри карточки.
        # ----------------------------------------------------

        for script in card.find_all(
            "script",
            attrs={"type": "application/ld+json"},
        ):
            raw_json = script.string or script.get_text()

            if not raw_json:
                continue

            try:
                data = json.loads(raw_json)
            except (ValueError, TypeError):
                continue

            stack = [data]

            while stack:
                current = stack.pop()

                if isinstance(current, dict):
                    for key in (
                        "datePublished",
                        "dateCreated",
                        "uploadDate",
                    ):
                        value = current.get(key)

                        if value:
                            result = cls._parse_datetime_value(
                                str(value)
                            )

                            if result:
                                return result

                    stack.extend(current.values())

                elif isinstance(current, list):
                    stack.extend(current)

        # ----------------------------------------------------
        # Способ 4. HTML-атрибуты, связанные с датой.
        # ----------------------------------------------------

        date_attribute_names = (
            "data-date",
            "data-time",
            "data-timestamp",
            "data-published-at",
            "datetime",
        )

        for tag in card.select(
            "[data-date], [data-time], [data-timestamp], "
            "[data-published-at], [datetime]"
        ):
            for attribute in date_attribute_names:
                value = tag.get(attribute)

                if not value:
                    continue

                result = cls._parse_datetime_value(
                    str(value)
                )

                if result:
                    return result

        # ----------------------------------------------------
        # Способ 5. Элементы, в классах которых есть date/time/publish.
        # ----------------------------------------------------

        for tag in card.select(
            '[class*="date" i], '
            '[class*="time" i], '
            '[class*="publish" i]'
        ):
            result = cls._extract_date_from_tag(tag)

            if result:
                return result

        # ----------------------------------------------------
        # Способ 6. Последняя попытка — текст карточки.
        # Ищем только известные шаблоны даты.
        # ----------------------------------------------------

        full_text = card.get_text(
            " ",
            strip=True,
        )

        text_patterns = (
            r"сегодня(?:\s+\d{1,2}:\d{2})?",
            r"вчера(?:\s+\d{1,2}:\d{2})?",
            r"\d+\s*(?:минуту|минуты|минут|мин\.)\s*назад",
            r"\d+\s*(?:час|часа|часов)\s*назад",
            r"\d+\s*(?:день|дня|дней)\s*назад",
            r"\d+\s*(?:неделю|недели|недель)\s*назад",
            r"\d+\s*(?:месяц|месяца|месяцев)\s*назад",
            r"\d{1,2}\.\d{1,2}(?:\.\d{2,4})?",
            (
                r"\d{1,2}\s+"
                r"(?:января|февраля|марта|апреля|мая|июня|"
                r"июля|августа|сентября|октября|ноября|декабря)"
                r"(?:\s+\d{4})?"
            ),
            (
                r"\b(?:понедельник|вторник|среду?|четверг|"
                r"пятницу?|субботу?|воскресенье)\b"
            ),
        )

        for pattern in text_patterns:
            match = re.search(
                pattern,
                full_text.lower(),
            )

            if not match:
                continue

            result = cls._parse_russian_date(
                match.group(0)
            )

            if result:
                return result

        return None

    # ========================================================
    # PARSE ITEMS
    # ========================================================

    def parse_items(
        self,
        html: str | None,
    ) -> list[dict]:

        if not html:
            return []

        soup = BeautifulSoup(
            html,
            "html.parser",
        )

        cards = soup.find_all(
            "div",
            attrs={"data-marker": "item"},
        )

        items = []

        for card in cards:

            # Название.
            title_block = card.find(
                "div",
                class_=re.compile("^titleStep"),
            )

            raw_title = (
                title_block.get_text(strip=True)
                if title_block
                else "Название отсутствует"
            )

            title = self.clean_text(raw_title)

            # Цена.
            price_meta = card.find(
                "meta",
                attrs={"itemprop": "price"},
            )

            price = self._parse_price(
                price_meta.get("content")
                if price_meta
                else None
            )

            # Описание.
            desc_block = card.find(
                "div",
                class_=re.compile("^bottomBlock"),
            )

            raw_desc = (
                desc_block.get_text(strip=True)
                if desc_block
                else "Описание отсутствует"
            )

            description = self.clean_text(
                raw_desc,
                150,
            )

            # ID объявления.
            item_id = card.get("data-item-id")

            # Ссылка.
            link_tag = card.find(
                "a",
                attrs={"data-marker": "item-title"},
            )

            href = (
                link_tag.get("href")
                if link_tag
                else None
            )

            item_url = (
                urljoin("https://www.avito.ru", href)
                if href
                else None
            )

            short_url = (
                clear_avito_url(item_url)
                if item_url
                else None
            )

            # Дата публикации.
            published_at = self._extract_published_at(
                card
            )

            published_at_iso = (
                published_at.isoformat()
                if published_at
                else None
            )

            if published_at is None:
                date_tag = card.select_one(
                    '[data-marker="item-date"]'
                )

                log.debug(
                    "AvitoParser: дата не найдена | ID: %s | %s | "
                    "tag_exists=%s | text=%r",
                    item_id,
                    title,
                    bool(date_tag),
                    (
                        date_tag.get_text(" ", strip=True)
                        if date_tag
                        else None
                    ),
                )

            items.append({
                "id": str(item_id) if item_id else None,
                "title": title,
                "price": price,
                "description": description,
                "url": short_url,
                "published_at": published_at_iso,
            })

        log.info(
            "AvitoParser: разобрано карточек: %d",
            len(items),
        )

        return items

    # ========================================================
    # OPTIONAL FALLBACK: ДОБОР ДАТЫ СО СТРАНИЦЫ ОБЪЯВЛЕНИЯ
    # ========================================================

    # [PATCH 7] protection-page detection + корректный сброс html
    # [PATCH A2] clear_avito_url применяется к карточке перед goto
    async def _fetch_published_at_from_item(
        self,
        url: str | None,
        page=None,
        timeout_ms: int | None = None,
        max_retries: int | None = None,
        base_delay: float | None = None,
    ) -> tuple[datetime | None, int | None, bool]:
        """
        Загружает страницу объявления и пытается извлечь
        published_at. Возвращает (datetime, http_status, page_dead).

        page_dead=True — page/target/browser мёртв, вызывающий должен
        пересоздать page (или браузер) и не тратить ретраи.

        Для НЕ-target исключений (TimeoutError и т.п.) поведение
        прежнее: до max_retries попыток с экспоненциальным бэкдоффом.
        Для TargetClosedError ретраи не делаются — сразу page_dead=True.

        429/403/439 → экспоненциальный бэкдофф:
            base_delay * 2**attempt + jitter(0..item_backoff_jitter_sec)

        [PATCH 7] Если HTTP 200, но HTML — антибот-страница,
        трактуем как 429 и ретраим.

        [PATCH A2] URL карточки прогоняется через clear_avito_url
        (вырезает slocation и s=104).

        Тайминги берутся из self.timeouts.
        """

        if not url or not self.context:
            return None, None, False

        # [PATCH A2] Чистим URL карточки от slocation/s=104.
        url_clean = clear_avito_url(url)

        t = self.timeouts
        if timeout_ms is None:
            timeout_ms = t.item_goto_timeout_ms
        if max_retries is None:
            max_retries = t.item_max_retries
        if base_delay is None:
            base_delay = t.item_base_delay_sec

        own_page = page is None

        if own_page:
            page = await self._new_enrich_page()
            if page is None:
                return None, None, True

        last_status: int | None = None
        page_dead = False

        try:
            html: str | None = None

            for attempt in range(max_retries + 1):
                html = None  # [PATCH 7] сброс перед каждой попыткой

                if not self._is_page_alive(page):
                    log.warning(
                        "AvitoParser: page closed before attempt %d/%d | %s",
                        attempt + 1,
                        max_retries + 1,
                        url_clean,
                    )
                    page_dead = True
                    break

                try:
                    response = await page.goto(
                        url_clean,
                        wait_until="domcontentloaded",
                        timeout=timeout_ms,
                    )
                    last_status = response.status if response else None

                except Exception as exc:
                    if self._is_target_closed_error(exc):
                        log.warning(
                            "AvitoParser: target closed (attempt %d/%d) — "
                            "no retries, page must be recreated | %s",
                            attempt + 1,
                            max_retries + 1,
                            url_clean,
                        )
                        page_dead = True
                        break

                    log.warning(
                        "AvitoParser: goto error (attempt %d/%d): %s | %s",
                        attempt + 1,
                        max_retries + 1,
                        type(exc).__name__,
                        url_clean,
                    )

                    if attempt < max_retries:
                        delay = (
                            base_delay * (2 ** attempt)
                            + random.uniform(0, t.item_backoff_jitter_sec)
                        )
                        await asyncio.sleep(delay)
                        continue

                    return None, last_status, page_dead

                if last_status in (403, 429, 439):
                    if attempt < max_retries:
                        delay = (
                            base_delay * (2 ** attempt)
                            + random.uniform(0, t.item_backoff_jitter_sec)
                        )
                        log.warning(
                            "AvitoParser: HTTP %s — backoff %.1fs "
                            "(attempt %d/%d) | %s",
                            last_status,
                            delay,
                            attempt + 1,
                            max_retries + 1,
                            url_clean,
                        )
                        await asyncio.sleep(delay)
                        continue

                    log.warning(
                        "AvitoParser: HTTP %s after %d attempts — "
                        "give up | %s",
                        last_status,
                        max_retries + 1,
                        url_clean,
                    )
                    return None, last_status, page_dead

                # Успех — читаем HTML.
                try:
                    html = await page.content()
                except Exception as exc:
                    if self._is_target_closed_error(exc):
                        log.warning(
                            "AvitoParser: target closed while reading "
                            "content | %s",
                            url_clean,
                        )
                        page_dead = True
                    else:
                        log.exception(
                            "AvitoParser: cannot read page content | %s",
                            url_clean,
                        )
                    break

                # [PATCH 7] HTTP 200, но HTML — антибот-страница.
                if self._is_protection_html(html):
                    log.warning(
                        "AvitoParser: protection page in item HTML "
                        "(attempt %d/%d) | %s",
                        attempt + 1,
                        max_retries + 1,
                        url_clean,
                    )
                    last_status = 429
                    if attempt < max_retries:
                        delay = (
                            base_delay * (2 ** attempt)
                            + random.uniform(0, t.item_backoff_jitter_sec)
                        )
                        await asyncio.sleep(delay)
                        continue
                    return None, last_status, page_dead

                # Настоящий успех.
                break

            if html is None:
                return None, last_status, page_dead

            soup = BeautifulSoup(html, "html.parser")

            for selector in (
                '[data-marker="item-view/item-date"]',
                'meta[itemprop="datePublished"]',
                'meta[property="article:published_time"]',
                'time[datetime]',
            ):
                tag = soup.select_one(selector)

                if not tag:
                    continue

                value = (
                    tag.get("content")
                    or tag.get("datetime")
                    or tag.get_text(" ", strip=True)
                )

                if not value:
                    continue

                parsed = (
                    self._parse_datetime_value(value)
                    or self._parse_russian_date(value)
                )

                if parsed:
                    return parsed, last_status, page_dead

            return None, last_status, page_dead

        finally:
            if own_page:
                try:
                    await page.close()
                except Exception:
                    pass

    async def enrich_missing_dates(
        self,
        items: list[dict],
        delay: tuple[float, float] | None = None,
        max_retries: int | None = None,
        search_id: int | None = None,
    ) -> None:
        """
        Добирает published_at со страницы объявления для карточек,
        где дата не найдена в поисковой выдаче.

        - одна вкладка на весь прогон;
        - 429/403/439 → экспоненциальный бэкдофф внутри фетчера;
        - адаптивная задержка: при rate-limit penalty растёт
          (потолок enrich_penalty_cap_sec), при нормальных ответах спадает;
        - TargetClosedError → page пересоздаётся, при мёртвом
          context перезапускается браузер; после enrich_max_consecutive_dead
          подряд смертей enrich-батч прерывается;
        - серия 429: после enrich_max_consecutive_429 подряд —
          ротация IP через rotate_ip_callback; при успехе:
            * перезапуск браузера (новый fingerprint),
            * перезагрузка cookies в новый context,
            * [PATCH 3] чистка stale cookies (cssid/pow_*/_avisc),
            * [PATCH A] warmup свежей сессии (главная → листинг)
              + сохранение свежих cookies через save_cookies_callback
              (внутри _warmup_fresh_session),
            * прогрев enrich_rotation_wait_sec,
            * продолжение батча (до enrich_max_rotations раз);
          иначе — RateLimitedDuringEnrich;
        - consecutive_429 сбрасывается ТОЛЬКО при реальном успехе
          (published_at получен), а не на timeout;
        - общий бюджет enrich_budget_sec < PROCESS_TIMEOUT.
        """

        if not items:
            return

        if not self._browser_context_alive():
            if not await self._restart_browser(
                "enrich_missing_dates: browser/context не запущен",
                reload_cookies=True,
            ):
                log.error(
                    "AvitoParser: enrich_missing_dates — не удалось восстановить browser/context; "
                    "добор published_at для этого батча пропущен",
                )
                return

        t = self.timeouts
        if delay is None:
            delay = t.enrich_delay_sec
        if max_retries is None:
            max_retries = t.enrich_max_retries

        base_low, base_high = delay
        penalty = 0.0

        MAX_CONSECUTIVE_DEAD = t.enrich_max_consecutive_dead
        consecutive_dead = 0

        MAX_CONSECUTIVE_429 = t.enrich_max_consecutive_429
        consecutive_429 = 0
        rotations_done = 0

        ENRICH_BUDGET_SEC = t.enrich_budget_sec
        enrich_started = asyncio.get_event_loop().time()
        processed = 0

        page = await self._new_enrich_page()
        if page is None:
            page = await self._recreate_page_or_browser()
        if page is None:
            log.error(
                "AvitoParser: enrich_missing_dates — page не создана после восстановления; "
                "published_at останется не заполнен для этого батча",
            )
            return

        try:
            for item in items:
                if item.get("published_at"):
                    continue

                if not item.get("url"):
                    continue

                if (
                    asyncio.get_event_loop().time() - enrich_started
                    > ENRICH_BUDGET_SEC
                ):
                    log.warning(
                        "AvitoParser: enrich budget %.0f сек исчерпан — "
                        "останавливаю добор даты (обработано %d из %d)",
                        ENRICH_BUDGET_SEC,
                        processed,
                        len(items),
                    )
                    break

                # Page умерла между карточками — пересоздаём заранее.
                if not self._is_page_alive(page):
                    log.warning(
                        "AvitoParser: enrich page dead - recreating before "
                        "item %s",
                        item.get("id"),
                    )
                    page = await self._recreate_page_or_browser()
                    if page is None:
                        log.error(
                            "AvitoParser: no live page - aborting enrich batch",
                        )
                        break

                published_at, status, page_dead = (
                    await self._fetch_published_at_from_item(
                        item["url"],
                        page=page,
                        max_retries=max_retries,
                    )
                )

                if page_dead:
                    consecutive_dead += 1
                    log.warning(
                        "AvitoParser: target closed during enrich "
                        "(consecutive=%d/%d) | %s",
                        consecutive_dead,
                        MAX_CONSECUTIVE_DEAD,
                        item.get("id"),
                    )

                    try:
                        await page.close()
                    except Exception:
                        pass

                    page = await self._recreate_page_or_browser()

                    if consecutive_dead >= MAX_CONSECUTIVE_DEAD:
                        log.error(
                            "AvitoParser: %d consecutive target closures — "
                            "aborting enrich batch",
                            consecutive_dead,
                        )
                        break

                    if page is not None:
                        # Одна повторная попытка для текущей карточки
                        # на свежей page.
                        published_at, status, page_dead = (
                            await self._fetch_published_at_from_item(
                                item["url"],
                                page=page,
                                max_retries=1,
                            )
                        )

                        if page_dead:
                            consecutive_dead += 1
                        else:
                            consecutive_dead = 0
                            if published_at:
                                item["published_at"] = (
                                    published_at.isoformat()
                                )
                                processed += 1
                            await asyncio.sleep(
                                random.uniform(base_low, base_high),
                            )
                    continue

                # Обычный путь.
                if status in (403, 429, 439):
                    consecutive_429 += 1
                    penalty = min(
                        penalty + t.enrich_penalty_step_sec,
                        t.enrich_penalty_cap_sec,
                    )
                    log.warning(
                        "AvitoParser: rate limit (HTTP %s) — "
                        "увеличиваю задержку до +%.1fs "
                        "(consecutive_429=%d/%d)",
                        status,
                        penalty,
                        consecutive_429,
                        MAX_CONSECUTIVE_429,
                    )

                    if consecutive_429 >= MAX_CONSECUTIVE_429:
                        rotated = False
                        if rotations_done < t.enrich_max_rotations:
                            rotated = await self._try_rotate_ip(search_id)

                        if rotated:
                            rotations_done += 1
                            consecutive_429 = 0
                            consecutive_dead = 0
                            penalty = 0.0

                            log.warning(
                                "AvitoParser: IP rotated after %d consecutive 429 — "
                                "restarting browser (new fingerprint), "
                                "reloading cookies, warming up %.1fs "
                                "(rotation %d/%d)",
                                MAX_CONSECUTIVE_429,
                                t.enrich_rotation_wait_sec,
                                rotations_done,
                                t.enrich_max_rotations,
                            )

                            # Новый fingerprint + актуальные cookies через
                            # единый механизм restart/reload, затем свежий warmup.
                            restarted = await self._restart_browser(
                                "enrich: IP rotated after consecutive 429",
                                reload_cookies=True,
                            )
                            if not restarted:
                                log.error(
                                    "AvitoParser: cannot restart after rotation "
                                    "— aborting enrich batch",
                                )
                                raise RateLimitedDuringEnrich(status)

                            try:
                                await asyncio.wait_for(
                                    self._clear_stale_session_cookies(),
                                    timeout=t.cookie_reload_timeout_sec,
                                )
                                # _warmup_fresh_session сам сохраняет
                                # свежие cookies через _save_fresh_cookies()
                                # при успехе.
                                warmed = await self._warmup_fresh_session()
                            except asyncio.CancelledError:
                                raise
                            except Exception:
                                log.exception(
                                    "AvitoParser: warmup after IP rotation failed"
                                )
                                warmed = False

                            if not warmed:
                                log.error(
                                    "AvitoParser: fresh session was not obtained "
                                    "after IP rotation — aborting enrich batch",
                                )
                                raise RateLimitedDuringEnrich(status)

                            page = await self._new_enrich_page()
                            if page is None:
                                log.error(
                                    "AvitoParser: no page after restart "
                                    "— aborting enrich batch",
                                )
                                raise RateLimitedDuringEnrich(status)

                            # Прогрев нового IP/fingerprint/cookies.
                            await asyncio.sleep(t.enrich_rotation_wait_sec)
                            continue

                        log.error(
                            "AvitoParser: %d consecutive HTTP %s — "
                            "aborting enrich batch (processed=%d/%d)",
                            consecutive_429,
                            status,
                            processed,
                            len(items),
                        )
                        raise RateLimitedDuringEnrich(status)

                else:
                    penalty = max(
                        penalty - t.enrich_penalty_decay_sec,
                        0.0,
                    )
                    consecutive_dead = 0

                    # Сбрасываем consecutive_429 только при реальном успехе.
                    # Timeout (status=None, published_at=None) счётчик НЕ обнуляет,
                    # иначе чередование 429/timeout никогда не доводит до ротации.
                    if published_at is not None:
                        consecutive_429 = 0

                if published_at:
                    item["published_at"] = (
                        published_at.isoformat()
                    )
                    processed += 1

                await asyncio.sleep(
                    random.uniform(base_low, base_high)
                    + penalty
                )

        finally:
            if page is not None:
                try:
                    await page.close()
                except Exception:
                    pass
