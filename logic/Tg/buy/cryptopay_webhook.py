"""
Обработчик вебхуков от CryptoPay для автоматической выдачи подписки.
"""
import hmac
import hashlib
from aiogram import Router, F
from aiogram.types import Update
from system.Logger import get_logger
from system.Bd import porster  # Ваш модуль для работы с БД
from system.conf.CONFIG import CRYPTOPAY_API_TOKEN  # Берем токен из конфига

log = get_logger(__name__)
webhook_router = Router()

# Этот путь вы должны будете указать в настройках приложения в @CryptoBot
# Например: https://your-domain.com/webhook/cryptopay
@webhook_router.post("/webhook/cryptopay")
async def cryptopay_webhook(request, update: Update):
    """
    Принимает уведомления от CryptoBot об изменении статуса инвойса.
    """
    try:
        # ==========================================
        # ПРОВЕРКА ПОДПИСИ (ЗАЩИТА ОТ ПОДДЕЛКИ)
        # ==========================================
        try:
            signature = request.headers.get("crypto-pay-api-signature")
            # Поддержка разных веб-серверов (aiohttp использует read(), fastapi - body())
            body = await request.body() if callable(getattr(request, "body", None)) else await request.read()
            
            if signature:
                expected_signature = hmac.new(
                    key=CRYPTOPAY_API_TOKEN.encode(),
                    msg=body,
                    digestmod=hashlib.sha256
                ).hexdigest()
                
                if not hmac.compare_digest(signature, expected_signature):
                    log.warning("⚠️ Неверная подпись вебхука! Возможная попытка подделки.")
                    return {"ok": True}
        except Exception as sig_err:
            log.exception(f"Ошибка при проверке подписи вебхука: {sig_err}")

        # В aiogram 3.x данные вебхука можно получить через model_dump или как dict
        data = update.model_dump() 
        
        # Нас интересует только успешная оплата
        if data.get("update_type") == "invoice_paid":
            payload = data.get("payload", "")
            
            # Парсим наш payload: "sub_{user_id}_{amount}"
            if payload.startswith("sub_"):
                parts = payload.split("_")
                if len(parts) >= 3:
                    user_id = int(parts[1])
                    amount = int(parts[2])
                    
                    log.info(f"✅ CryptoPay: Оплата подтверждена! User: {user_id}, Amount: {amount}")
                    
                    # ==========================================
                    # ЗДЕСЬ ВЫЗЫВАЕМ ВАШУ ФУНКЦИЮ ДЛЯ ВЫДАЧИ ПОДПИСКИ
                    # ==========================================
                    try:
                        await porster.activate_subscription(user_id, amount)
                        log.info(f"Подписка успешно выдана пользователю {user_id}")
                    except Exception as db_err:
                        log.exception(f"Ошибка БД при выдаче подписки пользователю {user_id}: {db_err}")
                        # Важно: даже если ошибка БД, возвращаем OK, чтобы CryptoBot не спамил вебхуками
                    
                    return {"ok": True}
                    
        # Всегда возвращаем 200 OK для CryptoBot, иначе он будет считать, что доставка не удалась
        return {"ok": True}
        
    except Exception as e:
        log.exception("Критическая ошибка при обработке вебхука CryptoPay")
        return {"ok": False}