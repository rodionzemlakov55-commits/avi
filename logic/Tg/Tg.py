"""Создание общего Telegram Bot и запуск пользовательского polling."""
from os import getenv

from dotenv import load_dotenv
from aiogram import Bot, Dispatcher
from aiogram.client.session.aiohttp import AiohttpSession
from aiogram.client.telegram import TelegramAPIServer

from system.Logger import get_logger
from logic.Tg import USERSBUTTOn, Addmins

log = get_logger(__name__)

# Все компоненты приложения используют один и тот же Bot и один маршрут к Telegram.
WORKER_URL = "https://xyuta.rodionzemlakov55.workers.dev"


def create_bot() -> Bot:
    """Создаёт общий Bot с Telegram API, направленным через Cloudflare Worker."""
    load_dotenv()
    token = getenv("TG_TOKEN", "").strip()
    if not token:
        raise RuntimeError("TG_TOKEN не задан в переменных окружения")

    api_server = TelegramAPIServer.from_base(WORKER_URL)
    session = AiohttpSession(api=api_server, timeout=60)
    return Bot(token=token, session=session)


async def start_bot(bot: Bot) -> None:
    """Создаёт Dispatcher и запускает polling на переданном общем Bot."""
    dp = Dispatcher()
    dp.include_router(USERSBUTTOn.router)
    dp.include_router(Addmins.router)

    log.info("Telegram polling запускается")
    await dp.start_polling(
        bot,
        polling_timeout=5,
        close_bot_session=False,
        handle_signals=False,
    )
