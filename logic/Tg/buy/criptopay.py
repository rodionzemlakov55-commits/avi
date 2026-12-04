"""
Модуль для работы с CryptoPay (CryptoBot) API.
Создание инвойсов и проверка статуса оплаты.
"""
import httpx
from typing import Optional, Dict, Any

# ВАЖНО: Укажите правильный путь к вашему файлу конфигурации!
# Если ваш файл с настройками называется config.py и лежит в system, то:
from system.conf.CONFIG import (
    CRYPTOPAY_API_TOKEN,
    CRYPTOPAY_API_URL,
    SUBSCRIPTION_PLANS,
    PENDING_PAYMENT_TTL,
    BOT_USERNAME
)

from system.Logger import get_logger

log = get_logger(__name__)


async def create_invoice(user_id: int, amount: int) -> str:
    """
    Создает инвойс в CryptoBot и возвращает ссылку на оплату.
    
    :param user_id: ID пользователя Telegram
    :param amount: Сумма оплаты (должна совпадать с ключом в SUBSCRIPTION_PLANS)
    :return: URL-ссылка на страницу оплаты
    """
    if amount not in SUBSCRIPTION_PLANS:
        log.error(f"Попытка создать инвойс на неизвестную сумму: {amount}")
        raise ValueError(f"Некорректная сумма подписки: {amount}")

    months = SUBSCRIPTION_PLANS[amount]
    
    # Формируем полезную нагрузку (payload). 
    # По ней мы потом узнаем, кто именно оплатил, без лишних запросов к БД.
    payload = f"sub_{user_id}_{amount}"

    headers = {
        "Crypto-Pay-API-Token": CRYPTOPAY_API_TOKEN,
        "Content-Type": "application/json"
    }

    data = {
        "amount": float(amount),
        "asset": "TON",  # Можно сделать параметром, но TON оптимален для РФ
        "description": f"Оплата подписки wparser_avito на {months} мес.",
        "payload": payload,
        "allow_comments": False,
        "allow_anonymous": False,
        "expires_in": PENDING_PAYMENT_TTL  # Время жизни счета (1800 сек = 30 мин)
    }

    log.info(f"Создание инвойса CryptoPay: user={user_id}, amount={amount}, env_url={CRYPTOPAY_API_URL}")

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.post(
                f"{CRYPTOPAY_API_URL}/createInvoice",
                headers=headers,
                json=data
            )
            response.raise_for_status()
            result = response.json()

            if result.get("ok"):
                invoice_url = result["result"]["bot_invoice_url"]
                invoice_id = result["result"]["invoice_id"]
                log.info(f"Инвойс успешно создан. ID: {invoice_id}, URL: {invoice_url}")
                return invoice_url
            else:
                error_msg = result.get("error", {}).get("message", "Неизвестная ошибка API")
                log.error(f"CryptoPay API вернул ошибку: {error_msg}")
                raise ValueError(f"Ошибка платежного шлюза: {error_msg}")

    except httpx.HTTPError as e:
        log.exception(f"HTTP ошибка при запросе к CryptoPay: {e}")
        raise RuntimeError("Не удалось связаться с платежным шлюзом. Попробуйте позже.")
    except Exception as e:
        log.exception(f"Непредвиденная ошибка при создании инвойса: {e}")
        raise RuntimeError("Внутренняя ошибка при создании счета")


async def check_invoice_status(invoice_id: int) -> Optional[Dict[str, Any]]:
    """
    Проверяет статус инвойса по его ID.
    Возвращает данные инвойса, если он найден, иначе None.
    """
    headers = {"Crypto-Pay-API-Token": CRYPTOPAY_API_TOKEN}

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(
                f"{CRYPTOPAY_API_URL}/getInvoices",
                headers=headers,
                params={"invoice_ids": invoice_id}
            )
            response.raise_for_status()
            result = response.json()

            if result.get("ok") and result.get("result"):
                return result["result"][0]  # Возвращаем первый (и единственный) инвойс
            
            return None
    except Exception as e:
        log.exception(f"Ошибка при проверке статуса инвойса {invoice_id}: {e}")
        return None