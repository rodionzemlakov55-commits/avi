"""Формирование и отправка новых объявлений пользователям Telegram."""

import asyncio
from datetime import datetime
from typing import Any

from aiogram import Bot
from aiogram.exceptions import (
    TelegramBadRequest,
    TelegramForbiddenError,
    TelegramNetworkError,
    TelegramNotFound,
    TelegramRetryAfter,
    TelegramServerError,
)

from system.Logger import get_logger

log = get_logger(__name__)

MAX_SEND_ATTEMPTS = 2
RETRY_DELAY_SEC = 2
MAX_RETRY_AFTER_SEC = 8
MAX_TITLE_LENGTH = 250
MAX_DESCRIPTION_LENGTH = 400


def _get(item: Any, name: str, default: Any = None) -> Any:
    """Поддерживает как SDK Item, так и обычный dict."""
    if isinstance(item, dict):
        return item.get(name, default)
    return getattr(item, name, default)


def _format_price(item: Any) -> str | None:
    price_string = _get(item, "price_string")
    if isinstance(price_string, str) and price_string.strip():
        return price_string.strip()

    price = _get(item, "price")
    if isinstance(price, (int, float)) and not isinstance(price, bool) and price > 0:
        return f"{price:,.0f}".replace(",", " ") + " ₽"

    return None


def format_advertisement(item: Any) -> str:
    """Собирает короткое Telegram-сообщение из Avito SDK Item."""
    title = str(_get(item, "title") or "Объявление Авито").strip()
    if len(title) > MAX_TITLE_LENGTH:
        title = title[: MAX_TITLE_LENGTH - 1].rstrip() + "…"

    lines = [f"🆕 {title}"]

    price = _format_price(item)
    if price:
        lines.append(f"💰 Цена: {price}")

    location = _get(item, "address") or _get(item, "location_name")
    if location:
        lines.append(f"📍 {str(location).strip()[:180]}")

    seller = _get(item, "seller_name")
    if seller:
        lines.append(f"👤 Продавец: {str(seller).strip()[:100]}")

    published_at = _get(item, "published_at")
    if isinstance(published_at, datetime):
        # Не меняем часовой пояс: показываем дату/время, которые вернул SDK.
        lines.append(f"🕒 Опубликовано: {published_at:%d.%m.%Y %H:%M}")

    description = _get(item, "description")
    if isinstance(description, str) and description.strip():
        clean_description = " ".join(description.split())
        if len(clean_description) > MAX_DESCRIPTION_LENGTH:
            clean_description = clean_description[: MAX_DESCRIPTION_LENGTH - 1].rstrip() + "…"
        lines.append("")
        lines.append(clean_description)

    url = str(_get(item, "url") or "").strip()
    if url:
        lines.append("")
        lines.append(f"🔗 {url}")

    return "\n".join(lines)


async def send_new_item(bot: Bot, tg_id: int, item: Any) -> bool:
    """Отправляет одно новое объявление. Возвращает True только при успехе.

    Постоянные ошибки (например, пользователь заблокировал бота) не повторяются.
    Сетевые/серверные ошибки получают одну повторную попытку.
    """
    if not isinstance(tg_id, int) or tg_id <= 0:
        log.error("usersparser: некорректный Telegram ID: %r", tg_id)
        return False

    text = format_advertisement(item)
    item_id = _get(item, "id") or _get(item, "item_id") or "unknown"

    for attempt in range(1, MAX_SEND_ATTEMPTS + 1):
        try:
            await bot.send_message(
                chat_id=tg_id,
                text=text,
                disable_web_page_preview=False,
            )
            log.info("usersparser: объявление %s отправлено пользователю %s", item_id, tg_id)
            return True

        except TelegramRetryAfter as exc:
            # Не задерживаем мониторинг надолго из-за большого Retry-After.
            if attempt >= MAX_SEND_ATTEMPTS or exc.retry_after > MAX_RETRY_AFTER_SEC:
                log.warning(
                    "usersparser: Telegram ограничил отправку объявления %s пользователю %s; retry_after=%s",
                    item_id,
                    tg_id,
                    exc.retry_after,
                )
                return False
            await asyncio.sleep(max(1, exc.retry_after))

        except (TelegramForbiddenError, TelegramBadRequest, TelegramNotFound) as exc:
            log.warning(
                "usersparser: постоянная ошибка отправки объявления %s пользователю %s: %s",
                item_id,
                tg_id,
                exc,
            )
            return False

        except (TelegramNetworkError, TelegramServerError) as exc:
            log.warning(
                "usersparser: временная ошибка отправки объявления %s, попытка %s/%s: %s",
                item_id,
                attempt,
                MAX_SEND_ATTEMPTS,
                exc,
            )
            if attempt < MAX_SEND_ATTEMPTS:
                await asyncio.sleep(RETRY_DELAY_SEC)

        except Exception:
            log.exception(
                "usersparser: неожиданная ошибка отправки объявления %s пользователю %s",
                item_id,
                tg_id,
            )
            return False

    log.error("usersparser: объявление %s не отправлено пользователю %s", item_id, tg_id)
    return False