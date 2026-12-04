# MVP STUB — реализация в следующей итерации. Сигнатура фиксирована.
"""Redis-хранилище (заглушка)."""


def is_seen(search_id: int, avito_id: str) -> bool:
    return False


def mark_seen(search_id: int, avito_id: str) -> None:
    pass


def push(task: dict) -> None:
    pass


def pop() -> dict | None:
    return None
