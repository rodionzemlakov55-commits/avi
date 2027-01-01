"""Единая точка запуска Telegram-бота, мониторинга Авито и Detector."""
import asyncio

from aiogram import Bot

from logic.Parser.monitor import monitor_loop
from logic.Tg.Tg import create_bot, start_bot
from system import Diag
from system.Bd import porster
from system.Detector import start_detector
from system.Logger import get_logger, clear_logs
from system.conf.CONFIG import ADMIN_IDS

log = get_logger(__name__)


async def _run_component(name: str, component) -> None:
    """Считает неожиданное нормальное завершение фонового компонента ошибкой."""
    await component
    raise RuntimeError(f"Фоновый компонент '{name}' завершился неожиданно")


async def _run_application(bot: Bot) -> None:
    """Запускает компоненты параллельно.

    БД инициализируется до запуска фоновых компонентов.
    """
    async with asyncio.TaskGroup() as task_group:
        task_group.create_task(
            _run_component("telegram-polling", start_bot(bot)),
            name="telegram-polling",
        )
        task_group.create_task(
            _run_component("avito-monitor", monitor_loop(bot)),
            name="avito-monitor",
        )

        if ADMIN_IDS:
            task_group.create_task(
                _run_component("error-detector", start_detector(bot)),
                name="error-detector",
            )
        else:
            log.warning("Detector не запущен: ADMIN_ID не задан")


async def main() -> None:
    bot: Bot | None = None

    # 0) Чистим старые логи ДО первого log.info(...) — чтобы новая сессия
    #    начиналась с чистого файла и без бэкапов ротации (app.log.1..5).
    clear_logs()

    log.info("Запуск приложения")
    try:
        # 1) Диагностика cookies.json.
        Diag.setup()

        # 2) Инициализация PostgreSQL до запуска монитора.
        log.info("Инициализация PostgreSQL")
        await porster.init()
        log.info("PostgreSQL готов")

        # 3) Общий Bot.
        bot = create_bot()
        log.info("Общий Telegram Bot создан")

        # 4) Запуск компонентов параллельно.
        await _run_application(bot)

    except asyncio.CancelledError:
        log.info("Получена отмена задач приложения")
        raise
    except Exception:
        log.exception("Критическая ошибка приложения")
        raise
    finally:
        Diag.summary()

        if bot is not None:
            try:
                await bot.session.close()
                log.info("Telegram-сессия закрыта")
            except Exception:
                log.exception("Ошибка при закрытии Telegram-сессии")

        try:
            await porster.close()
        except Exception:
            log.exception("Ошибка при закрытии PostgreSQL pool")

        log.info("Приложение остановлено")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        log.info("Остановка пользователем (Ctrl+C)")
