"""Оперативное уведомление администраторов об ошибках приложения.

Detector больше не перечитывает лог-файл по таймеру. Он подписывается на
ERROR/CRITICAL записи стандартного logging и сразу ставит их в asyncio-очередь.
Для отправки используется общий Bot, созданный в run.py.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import time
from collections import OrderedDict
from datetime import datetime
from pathlib import Path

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
from system.conf.CONFIG import ADMIN_IDS

log = get_logger(__name__)

QUEUE_MAX_SIZE = 200
DUPLICATE_WINDOW_SEC = 60
MAX_REMEMBERED_ERRORS = 1000
MAX_MESSAGE_LENGTH = 3500
SEND_ATTEMPTS = 2
SEND_RETRY_DELAY_SEC = 2
MAX_RETRY_AFTER_SEC = 8

# Убираем из Telegram-сообщений наиболее типичные формы секретов.
_SECRET_PATTERNS = (
    re.compile(r"(?i)(\b(?:[A-Z0-9_]*(?:TOKEN|PASSWORD|PASSWD|SECRET|API[_-]?KEY|AUTHORIZATION|POSTGRES_DSN))\b\s*[:=]\s*)([^\s,;]+)"),
    re.compile(r"(?i)(\bBearer\s+)[A-Za-z0-9._~+/-]+=*"),
    re.compile(r"(://)[^/@\s]+:[^/@\s]+@"),
)


def _redact(value: str) -> str:
    text = value
    text = _SECRET_PATTERNS[0].sub(r"\1[СКРЫТО]", text)
    text = _SECRET_PATTERNS[1].sub(r"\1[СКРЫТО]", text)
    text = _SECRET_PATTERNS[2].sub(r"\1[СКРЫТО]@", text)
    return text


def _record_fingerprint(record: logging.LogRecord) -> str:
    try:
        message = record.getMessage()
    except Exception:
        message = record.msg.__class__.__name__

    exception_text = ""
    if record.exc_info:
        exc_type, exc_value, _ = record.exc_info
        exception_text = f"{getattr(exc_type, '__name__', '')}:{exc_value}"

    raw = "|".join(
        (
            record.name,
            record.pathname,
            record.levelname,
            message,
            exception_text,
        )
    )
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()


def _format_record(record: logging.LogRecord, repeated_count: int = 0) -> str:
    try:
        message = record.getMessage()
    except Exception:
        message = "Не удалось прочитать текст лог-сообщения"

    filename = Path(record.pathname).name if record.pathname else "неизвестно"
    timestamp = datetime.fromtimestamp(record.created).strftime("%d.%m.%Y %H:%M:%S")

    lines = [
        "🚨 Ошибка приложения",
        f"Уровень: {record.levelname}",
        f"Модуль: {record.name}",
        f"Файл: {filename}:{record.lineno}",
        f"Функция: {record.funcName or 'неизвестно'}",
        f"Время: {timestamp}",
        f"Сообщение: {_redact(str(message))}",
    ]

    if record.exc_info:
        exc_type, exc_value, _ = record.exc_info
        type_name = getattr(exc_type, "__name__", "Exception")
        lines.append(f"Исключение: {type_name}: {_redact(str(exc_value))}")

    if repeated_count:
        lines.append(f"Повторений за интервал подавления: {repeated_count}")

    result = "\n".join(lines)
    if len(result) > MAX_MESSAGE_LENGTH:
        result = result[: MAX_MESSAGE_LENGTH - 30].rstrip() + "\n… сообщение сокращено"
    return result


class _TelegramErrorHandler(logging.Handler):
    """Безопасно передаёт LogRecord из любого потока в asyncio-очередь."""

    def __init__(self, loop: asyncio.AbstractEventLoop, queue: asyncio.Queue[logging.LogRecord]):
        super().__init__(level=logging.ERROR)
        self._loop = loop
        self._queue = queue

    def emit(self, record: logging.LogRecord) -> None:
        # Не отправляем ошибки самого Detector, иначе сбой доставки создаст цикл.
        if record.name == __name__ or record.name.startswith(f"{__name__}."):
            return
        if record.levelno < logging.ERROR:
            return

        try:
            self._loop.call_soon_threadsafe(self._enqueue, record)
        except RuntimeError:
            # Event loop уже закрывается.
            return

    def _enqueue(self, record: logging.LogRecord) -> None:
        if self._queue.full():
            try:
                self._queue.get_nowait()
                self._queue.task_done()
            except asyncio.QueueEmpty:
                pass
        try:
            self._queue.put_nowait(record)
        except asyncio.QueueFull:
            # Защита от редкой гонки при заполнении очереди.
            pass


class _ErrorNotifier:
    def __init__(self, bot: Bot, admin_ids: tuple[int, ...], loop: asyncio.AbstractEventLoop):
        self.bot = bot
        self.admin_ids = admin_ids
        self.queue: asyncio.Queue[logging.LogRecord] = asyncio.Queue(maxsize=QUEUE_MAX_SIZE)
        self.handler = _TelegramErrorHandler(loop, self.queue)
        self.root_logger = logging.getLogger()
        self.last_sent: OrderedDict[str, float] = OrderedDict()
        self.suppressed: dict[str, int] = {}

    def install(self) -> None:
        self.root_logger.addHandler(self.handler)
        log.info("Detector подключён к logging: уведомления ERROR/CRITICAL будут отправляться сразу")

    def uninstall(self) -> None:
        self.root_logger.removeHandler(self.handler)
        self.handler.close()

    def _should_suppress(self, record: logging.LogRecord) -> tuple[bool, int]:
        now = time.monotonic()
        key = _record_fingerprint(record)
        previous = self.last_sent.get(key)

        if previous is not None and now - previous < DUPLICATE_WINDOW_SEC:
            self.suppressed[key] = self.suppressed.get(key, 0) + 1
            return True, 0

        repeated_count = self.suppressed.pop(key, 0)
        self.last_sent[key] = now
        self.last_sent.move_to_end(key)

        while len(self.last_sent) > MAX_REMEMBERED_ERRORS:
            old_key, _ = self.last_sent.popitem(last=False)
            self.suppressed.pop(old_key, None)

        return False, repeated_count

    async def _send_to_admin(self, admin_id: int, text: str) -> bool:
        for attempt in range(1, SEND_ATTEMPTS + 1):
            try:
                await self.bot.send_message(
                    chat_id=admin_id,
                    text=text,
                    disable_web_page_preview=True,
                )
                return True
            except TelegramRetryAfter as exc:
                delay = int(exc.retry_after)
                if attempt >= SEND_ATTEMPTS or delay > MAX_RETRY_AFTER_SEC:
                    log.warning(
                        "Detector: Telegram ограничил отправку админу %s; retry_after=%s",
                        admin_id,
                        exc.retry_after,
                    )
                    return False
                await asyncio.sleep(max(1, delay))
            except (TelegramForbiddenError, TelegramBadRequest, TelegramNotFound) as exc:
                log.warning("Detector: постоянная ошибка отправки админу %s: %s", admin_id, exc)
                return False
            except (TelegramNetworkError, TelegramServerError) as exc:
                if attempt >= SEND_ATTEMPTS:
                    log.warning("Detector: не удалось доставить уведомление админу %s: %s", admin_id, exc)
                    return False
                await asyncio.sleep(SEND_RETRY_DELAY_SEC)
            except Exception as exc:
                # Не используем log.exception/error здесь: это вызвало бы рекурсию Detector.
                log.warning("Detector: неожиданная ошибка отправки админу %s: %s", admin_id, exc)
                return False
        return False

    async def _notify(self, record: logging.LogRecord) -> None:
        suppressed, repeated_count = self._should_suppress(record)
        if suppressed:
            return

        text = _format_record(record, repeated_count)
        delivered = 0
        for admin_id in self.admin_ids:
            if await self._send_to_admin(admin_id, text):
                delivered += 1

        if delivered:
            log.info("Detector: уведомление об ошибке доставлено администраторам (%s/%s)", delivered, len(self.admin_ids))
        else:
            log.warning("Detector: уведомление об ошибке не удалось доставить ни одному администратору")

    async def run(self) -> None:
        while True:
            record = await self.queue.get()
            try:
                await self._notify(record)
            except asyncio.CancelledError:
                raise
            except Exception:
                # Ошибка обработки одного события не должна останавливать Detector.
                log.exception("Detector: внутренняя ошибка обработки события")
            finally:
                self.queue.task_done()


async def start_detector(bot: Bot) -> None:
    """Подключает оперативный детектор и обслуживает очередь до остановки приложения."""
    admin_ids = tuple(sorted(ADMIN_IDS))
    if not admin_ids:
        log.warning("Detector не запущен: ADMIN_ID не задан")
        await asyncio.Event().wait()
        return

    loop = asyncio.get_running_loop()
    notifier = _ErrorNotifier(bot, admin_ids, loop)
    notifier.install()
    log.info("Detector запущен; администраторов: %d; очередь: %d", len(admin_ids), QUEUE_MAX_SIZE)

    try:
        await notifier.run()
    except asyncio.CancelledError:
        log.info("Detector остановлен")
        raise
    finally:
        notifier.uninstall()