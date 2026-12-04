"""Фасад: гарды доступа + бизнес-операции. Только правила, SQL — в porster."""
from __future__ import annotations

import functools
from typing import Callable, Awaitable

from aiogram import types
from aiogram.filters import BaseFilter
from aiogram.types import TelegramObject

from system.conf.CONFIG import ADMIN_IDS
from system.Bd import porster, Red
from system.Logger import get_logger

log = get_logger(__name__)


# ==========================================
# ИСКЛЮЧЕНИЯ
# ==========================================

class BusinessError(Exception):
    """Базовое исключение бизнес-правил."""
    pass


class AccessDeniedError(BusinessError):
    pass


class NoActiveSubscriptionError(BusinessError):
    def __init__(self, tg_id: int):
        self.tg_id = tg_id
        super().__init__(f"Нет активной подписки у {tg_id}")


class SearchesLimitExceededError(BusinessError):
    def __init__(self, limit: int, current: int):
        self.limit = limit
        self.current = current
        super().__init__(f"Лимит поисков: {current}/{limit}")


class UserBlockedError(BusinessError):
    def __init__(self, tg_id: int):
        self.tg_id = tg_id
        super().__init__(f"Пользователь {tg_id} заблокирован")


class PaymentNotFoundError(BusinessError):
    def __init__(self, external_id: str):
        self.external_id = external_id
        super().__init__(f"Платёж {external_id} не найден")


class TariffNotFoundError(BusinessError):
    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(f"Тариф не найден: {reason}")


# ==========================================
# ГАРД ДОСТУПА: фильтр aiogram для админов
# ==========================================

class AdminFilter(BaseFilter):
    async def __call__(self, event: TelegramObject) -> bool:
        user_id = getattr(getattr(event, "from_user", None), "id", None)
        return user_id in ADMIN_IDS


# ==========================================
# ДЕКОРАТОР: для функциональных хендлеров
# ==========================================

def admin_only(handler: Callable[..., Awaitable]):
    @functools.wraps(handler)
    async def wrapper(message: types.Message, *args, **kwargs):
        if message.from_user.id not in ADMIN_IDS:
            log.warning("access denied: user=%s handler=%s",
                        message.from_user.id, handler.__name__)
            return
        return await handler(message, *args, **kwargs)
    return wrapper


# ==========================================
# ПОЛЬЗОВАТЕЛИ
# ==========================================

async def register_user(tg_id: int, username: str | None = None) -> dict:
    """Upsert пользователя. Вызывается при покупке / админ-выдаче / поиске."""
    record = await porster.register_user(tg_id, username)
    return dict(record) if record else {}


async def get_or_create_user(tg_id: int, username: str | None = None) -> dict:
    """Алиас register_user (для совместимости). /start его НЕ вызывает."""
    return await register_user(tg_id, username)



# ==========================================
# МОНИТОРИНГ: активные поиски
# ==========================================

async def get_active_searches() -> list[dict]:
    """Получить активные поиски для monitor.py через porster."""
    records = await porster.get_active_searches()
    return [dict(record) for record in records]
# ==========================================
# ПОИСКИ: MVP-путь (без проверки подписки)
# ==========================================

async def add_search_mvp(tg_id: int, url: str, username: str | None = None) -> int:
    """
    MVP-путь: регистрирует юзера (upsert) и добавляет поиск без проверки подписки.
    Пробный период/лимиты — позже. Сейчас это рабочий путь для ссылок.
    """
    return await porster.add_search_mvp(tg_id, url, username)


# ==========================================
# ПОИСКИ: v2-путь (с проверкой подписки и лимита)
# ==========================================

async def add_search(tg_id: int, url: str) -> int:
    """Добавить поиск с проверкой подписки и лимита (для v2)."""
    user = await porster.get_user_by_tg(tg_id)
    if not user:
        raise NoActiveSubscriptionError(tg_id)
    if user.get("is_blocked"):
        raise UserBlockedError(tg_id)

    subscription = await porster.get_active_subscription(user["id"])
    if not subscription:
        raise NoActiveSubscriptionError(tg_id)

    max_searches = subscription["max_searches"]
    if max_searches != -1:
        current_count = await porster.count_active_searches(user["id"])
        if current_count >= max_searches:
            raise SearchesLimitExceededError(
                limit=max_searches, current=current_count
            )

    return await porster.add_search(user["id"], url)


async def get_user_searches(tg_id: int) -> list[dict]:
    user = await porster.get_user_by_tg(tg_id)
    if not user:
        return []
    records = await porster.get_user_searches(user["id"])
    return [dict(r) for r in records]

async def delete_search(tg_id: int, search_id: int) -> bool:
    """Удалить поиск пользователя, предварительно проверив владельца."""
    user = await porster.get_user_by_tg(tg_id)
    if not user:
        return False

    return await porster.delete_search(
        int(user["id"]),
        int(search_id),
    )


async def get_search_items(search_id: int, limit: int = 5) -> list[dict]:
    records = await porster.get_search_items(search_id, limit=limit)
    return [dict(r) for r in records]


# ==========================================
# ПОДПИСКА И ПЛАТЕЖИ: правила
# ==========================================

async def activate_subscription(tg_id: int, amount) -> dict:
    """
    Выдаёт подписку по сумме платежа (вебхук).
    Если юзера нет — регистрирует (покупка = осознанное действие).
    """
    user = await porster.get_user_by_tg(tg_id)
    if not user:
        user = await porster.register_user(tg_id, None)
    if user.get("is_blocked"):
        raise UserBlockedError(tg_id)

    tariff = await porster.get_tariff_by_price(amount, "RUB")
    if not tariff or not tariff["is_active"]:
        raise TariffNotFoundError(f"цена {amount} RUB")

    sub = await porster.create_subscription(
        user_id=user["id"],
        tariff_id=tariff["id"],
        duration_days=tariff["duration_days"],
    )
    log.info("subscription activated: tg_id=%s amount=%s", tg_id, amount)
    return dict(sub) if sub else {}


async def confirm_payment(external_id: str) -> dict | None:
    """Подтверждает платёж и активирует подписку (идемпотентно)."""
    payment = await porster.get_payment_by_external_id(external_id)
    if not payment:
        raise PaymentNotFoundError(external_id)

    if payment["status"] == "success":
        return dict(payment)

    tariff = await porster.get_tariff_by_price(payment["amount"], payment["currency"])
    if not tariff or not tariff["is_active"]:
        raise TariffNotFoundError(
            f"цена {payment['amount']} {payment['currency']}"
        )

    sub = await porster.create_subscription(
        user_id=payment["user_id"],
        tariff_id=tariff["id"],
        duration_days=tariff["duration_days"],
    )
    await porster.mark_payment_success(payment["id"])
    await porster.link_payment_to_subscription(payment["id"], sub["id"])

    updated = await porster.get_payment_by_external_id(external_id)
    return dict(updated) if updated else None


# ==========================================
# АДМИН: подписки
# ==========================================

async def admin_list_tariffs() -> list[dict]:
    records = await porster.get_active_tariffs()
    return [dict(r) for r in records]


async def admin_grant_subscription(tg_id: int, tariff_id: int) -> dict:
    """Выдать подписку по выбранному тарифу. Регает юзера, если нет."""
    user = await porster.get_user_by_tg(tg_id)
    if not user:
        user = await porster.register_user(tg_id, None)
    if user.get("is_blocked"):
        raise UserBlockedError(tg_id)

    tariff = await porster.get_tariff_by_id(tariff_id)
    if not tariff:
        raise TariffNotFoundError(f"id {tariff_id}")
    if not tariff["is_active"]:
        raise TariffNotFoundError(f"id {tariff_id} неактивен")

    sub = await porster.create_subscription(
        user_id=user["id"],
        tariff_id=tariff["id"],
        duration_days=tariff["duration_days"],
    )
    log.info("admin granted subscription: tg_id=%s tariff_id=%s", tg_id, tariff_id)
    return dict(sub) if sub else {}


# ==========================================
# АДМИН: пользователи
# ==========================================

async def admin_get_all_users() -> list[dict]:
    records = await porster.get_all_users()
    return [dict(r) for r in records]


async def admin_get_stats() -> dict:
    return await porster.get_system_stats()


async def admin_block_user(tg_id: int) -> None:
    await porster.block_user(tg_id, blocked=True)
    log.info("admin blocked user %s", tg_id)


# ==========================================
# АДМИН: прокси
# ==========================================

async def admin_add_proxies(candidates: list[str], added_by: int) -> int:
    return await porster.add_proxies(candidates, added_by)


async def admin_proxy_stats() -> dict:
    return await porster.proxy_stats()


async def admin_get_free_proxies(limit: int = 50) -> list[str]:
    return await porster.get_free_proxies(limit=limit)


# ==========================================
# REDIS-КЭШ (без бизнес-логики)
# ==========================================

async def mark_seen(search_id: int, avito_id: str) -> None:
    Red.mark_seen(search_id, avito_id)


def is_seen(search_id: int, avito_id: str) -> bool:
    return Red.is_seen(search_id, avito_id)