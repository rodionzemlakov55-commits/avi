"""Заглушка YooMoney для MVP. Имитирует создание инвойса."""
from system.Logger import get_logger

log = get_logger(__name__)


async def create_invoice(tg_id: int, amount: int) -> str:
    """
    Заглушка: возвращает фейковую ссылку на оплату.
    В реальности здесь должен быть вызов YooMoney Quickpay API.
    """
    fake_operation_id = f"fake_yoomoney_{tg_id}_{amount}"
    fake_url = f"https://yoomoney.ru/quickpay/confirm?fake={fake_operation_id}"
    
    log.info(
        "🧪 [ЗАГЛУШКА YooMoney] Создана фейковая ссылка: "
        "tg_id=%s, amount=%s, url=%s",
        tg_id, amount, fake_url
    )
    
    return fake_url