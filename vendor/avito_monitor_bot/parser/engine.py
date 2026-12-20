
from __future__ import annotations

import json
import logging
import re
import unicodedata

from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlparse, urljoin, unquote
from zoneinfo import ZoneInfo

from camoucat.async_api import AsyncCamoucat
from bs4 import BeautifulSoup
from bs4.element import Tag

from .clear_url import clear_avito_url


log = logging.getLogger(__name__)

MOSCOW_TZ = ZoneInfo("Europe/Moscow")


class AvitoParser:
    """
    Автономный парсер Avito на Camoucat.

    Не зависит от Telegram, PostgreSQL и config.config.

    Поддерживает:
    - постоянный browser context;
    - загрузку cookies;
    - извлечение карточек объявлений;
    - извлечение даты публикации published_at.
    """

    def __init__(
        self,
        proxy: str | None = None,
        headless: bool = False,
    ):
        self.proxy = proxy
        self.headless = headless

        self.browser_manager = None
        self.browser = None
        self.context = None

        self.last_status: int | None = None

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

    async def start(self) -> None:
        if self.browser and self.context:
            return

        log.info("AvitoParser: запускаю Camoucat")

        self.browser_manager = AsyncCamoucat(
            headless=self.headless,
            humanize=True,
            window=(1920, 1080),
            geoip=False,
            proxy=self.proxy_config(),
            os="windows",
            locale="ru-RU",
        )

        try:
            self.browser = await self.browser_manager.__aenter__()

            self.context = await self.browser.new_context(
                viewport={
                    "width": 1920,
                    "height": 1080,
                },
                locale="ru-RU",
                timezone_id="Europe/Moscow",
            )

            log.info("AvitoParser: Camoucat запущен")

        except Exception:
            log.exception("AvitoParser: ошибка запуска браузера")
            await self.close()
            raise

    # ========================================================
    # CLOSE BROWSER
    # ========================================================

    async def close(self) -> None:
        log.info("AvitoParser: закрываю браузер")

        if self.context:
            try:
                await self.context.close()
            except Exception:
                log.exception(
                    "AvitoParser: ошибка закрытия контекста"
                )
            finally:
                self.context = None

        if self.browser_manager:
            try:
                await self.browser_manager.__aexit__(
                    None,
                    None,
                    None,
                )
            except Exception:
                log.exception(
                    "AvitoParser: ошибка закрытия Camoucat"
                )
            finally:
                self.browser_manager = None
                self.browser = None

        log.info("AvitoParser: браузер закрыт")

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
    # GET PAGE HTML
    # ========================================================

    async def get_page_html(
        self,
        url: str,
    ) -> str | None:

        if not self.context:
            await self.start()

        self.last_status = None
        page = await self.context.new_page()

        try:

            async def block_heavy_resources(route):
                resource_type = route.request.resource_type

                if resource_type in ("image", "media"):
                    await route.abort()
                    return

                request_url = route.request.url.lower()

                heavy_domains = (
                    "mc.yandex.ru",
                    "google-analytics.com",
                    "yandex.ru/clck",
                    "top-fwz1.mail.ru",
                )

                if any(
                    domain in request_url
                    for domain in heavy_domains
                ):
                    await route.abort()
                    return

                await route.continue_()

            await page.route(
                "**/*",
                block_heavy_resources,
            )

            clean_url = clear_avito_url(url)

            response = await page.goto(
                clean_url,
                wait_until="domcontentloaded",
                timeout=60000,
            )

            if response:
                self.last_status = response.status

            log.info(
                "AvitoParser: HTTP %s | %s",
                self.last_status,
                page.url,
            )

            if self.last_status not in (403, 429, 439):
                try:
                    await page.wait_for_selector(
                        'div[data-marker="item"]',
                        timeout=10000,
                    )
                except Exception:
                    await page.wait_for_timeout(1500)

            title = await page.title()

            log.info(
                "AvitoParser: заголовок страницы: %s",
                title,
            )

            return await page.content()

        except Exception:
            log.exception(
                "AvitoParser: ошибка загрузки страницы %s",
                clean_url if "clean_url" in locals() else url,
            )
            return None

        finally:
            try:
                await page.close()
            except Exception:
                pass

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

        # Несколько минут назад.
        if "только что" in text:
            return now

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

        if re.search(r"\bчас назад\b", text):
            return now - timedelta(hours=1)

        # Даты вида 20.12.2026 или 20.12.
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

            # Если год не указан и дата оказалась в будущем,
            # вероятно, объявление опубликовано в прошлом году.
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

        # Сначала проверяем структурированные атрибуты.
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

        # Затем текст элемента.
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

        for tag in card.find_all(True):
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
        # Способ 5. Элементы, в классах которых есть date/time.
        # ----------------------------------------------------

        for tag in card.find_all(True):
            classes = tag.get("class", [])

            if isinstance(classes, str):
                classes = [classes]

            class_text = " ".join(classes).lower()

            if any(
                word in class_text
                for word in ("date", "time", "publish")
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
            r"\d{1,2}\.\d{1,2}(?:\.\d{2,4})?",
            (
                r"\d{1,2}\s+"
                r"(?:января|февраля|марта|апреля|мая|июня|"
                r"июля|августа|сентября|октября|ноября|декабря)"
                r"(?:\s+\d{4})?"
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
                log.warning(
                    "AvitoParser: дата публикации не найдена | ID: %s | %s",
                    item_id,
                    title,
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
