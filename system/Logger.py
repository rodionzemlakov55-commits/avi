"""Единый логгер: ротация файла + консоль. Все логгеры пишут через root."""

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

from system.conf.CONFIG import LOG_PATH

_FMT = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"
_FORMATTER = logging.Formatter(_FMT)
_CONFIGURED = False


def _configure_root() -> None:
    """Настраивает root-логгер один раз. Все модули пишут через него."""
    global _CONFIGURED
    if _CONFIGURED:
        return
    _CONFIGURED = True

    root = logging.getLogger()
    root.setLevel(logging.INFO)

    # Консоль
    sh = logging.StreamHandler()
    sh.setFormatter(_FORMATTER)
    root.addHandler(sh)

    # Файл с ротацией: 10 MB × 5 файлов = до 50 MB максимум
    Path(LOG_PATH).parent.mkdir(parents=True, exist_ok=True)
    fh = RotatingFileHandler(
        LOG_PATH,
        maxBytes=10 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    fh.setFormatter(_FORMATTER)
    root.addHandler(fh)


def get_logger(name: str) -> logging.Logger:
    _configure_root()
    return logging.getLogger(name)


def clear_logs() -> None:
    """Удаляет/обнуляет все логи перед запуском приложения.

    Что делает:
      1. Удаляет бэкапы ротации: <LOG_PATH>.1 ... <LOG_PATH>.5.
      2. Если root уже имеет FileHandler (файл открыт на запись) —
         обнуляет его поток через seek(0)+truncate(0). Работает и на
         Linux, и на Windows; активный handler не ломается.
      3. Если handler'ов ещё нет (clear_logs вызвали до первого
         get_logger) — создаёт/обнуляет файл LOG_PATH.

    Вызывать В НАЧАЛЕ main(), до первого log.info(...).
    Повторный вызов безопасен.
    """
    path = Path(LOG_PATH)

    # 1. Удалить бэкапы ротации (app.log.1, app.log.2, ...).
    for backup in path.parent.glob(f"{path.name}.*"):
        try:
            backup.unlink()
        except OSError:
            pass

    # 2. Обнулить активный FileHandler, если он уже создан.
    #    (root создаётся при первом get_logger — т.е. при импорте run.py
    #     handler уже есть, и файл открыт на запись).
    root = logging.getLogger()
    truncated = False
    for handler in list(root.handlers):
        if not isinstance(handler, logging.FileHandler):
            continue
        stream = getattr(handler, "stream", None)
        if stream is None:
            continue
        try:
            handler.acquire()
            try:
                stream.seek(0)
                stream.truncate(0)
                stream.flush()
            finally:
                handler.release()
            truncated = True
        except Exception:
            pass

    # 3. Если handler'ов нет (вызвали до первого get_logger) —
    #    создаём/обнуляем файл напрямую.
    if not truncated:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "w", encoding="utf-8"):
                pass
        except OSError:
            pass
