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