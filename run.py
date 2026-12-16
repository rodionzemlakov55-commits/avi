"""Единая точка запуска Telegram-бота, мониторинга Авито и Detector."""
import asyncio

from aiogram import Bot

from logic.Parser.monitor import monitor_loop
from logic.Parser.refresh_cookies import main as refresh_loop
from logic.Tg.Tg import create_bot, start_bot
from system import Diag
from system.Bd import porster
from system.Detector import start_detector
from system.Logger import get_logger
from system.conf.CONFIG import ADMIN_IDS

log = get_logger(__name__)


async def _run_component(name: str, component) -> None:
    """Считает неожиданное нормальное завершение фонового компонента ошибкой."""
    await component
    raise RuntimeError(f"Фоновый компонент '{name}' завершился неожиданно")


async def _safe_refresh() -> None:
    """Refresh cookies в бесконечном цикле.

    ВАЖНО: запускается ПОСЛЕ porster.init() — БД уже доступна.
    refresh_loop() = refresh_cookies.main() — внутри while True.
    """
    while True:
        try:
            await refresh_loop()
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("cookies-refresher упал — перезапуск через 5 мин")
            await asyncio.sleep(300)


async def _run_application(bot: Bot) -> None:
    """Запускает компоненты параллельно.

    ВАЖНО: вызывается ПОСЛЕ porster.init() — БД инициализирована,
    поэтому refresh_loop увидит рабочий пул → прокси из БД.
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
        task_group.create_task(
            _safe_refresh(),
            name="cookies-refresher",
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

    log.info("Запуск приложения")
    try:
        # 0) Diag — один раз при старте (снимок cookies.json в лог)
        Diag.setup()

        # 1) БД ПЕРВЫМ — до всех задач (refresh читает прокси из БД)
        log.info("Инициализация PostgreSQL")
        await porster.init()
        log.info("PostgreSQL готов")

        # 2) Общий Bot
        bot = create_bot()
        log.info("Общий Telegram Bot создан")

        # 3) Все компоненты параллельно (TaskGroup)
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
    except KeyboardInterrupt:
        log.info("Остановка пользователем (Ctrl+C)")
