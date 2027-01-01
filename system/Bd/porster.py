"""Модуль работы с PostgreSQL для бота. Только SQL, без бизнес-логики."""
import asyncio
import uuid
import time

import asyncpg

from system.conf import CONFIG
from system.Logger import get_logger

log = get_logger(__name__)

# ==========================================
# ИНФРАСТРУКТУРА: пул соединений
# ==========================================

_pool: asyncpg.Pool | None = None
DB_COMMAND_TIMEOUT = 30.0


async def init() -> None:
    """Создаёт пул для runtime (вызывается в run.py при старте)."""
    global _pool
    if _pool is not None:
        log.warning("init() вызван повторно — пул уже создан, пропускаем")
        return

    if not CONFIG.POSTGRES_DSN:
        raise ValueError("POSTGRES_DSN не задан в .env")

    start = time.perf_counter()
    _pool = await asyncpg.create_pool(
        dsn=CONFIG.POSTGRES_DSN,
        min_size=1,
        max_size=5,
        command_timeout=DB_COMMAND_TIMEOUT,
        timeout=10.0,
        max_inactive_connection_lifetime=60.0,
        statement_cache_size=0,  # PgBouncer
        server_settings={
            "statement_timeout": str(int(DB_COMMAND_TIMEOUT * 1000)),
            "application_name": "avito_bot",
        },
    )

    try:
        async with _pool.acquire() as conn:
            await asyncio.wait_for(conn.fetchval("SELECT 1"), timeout=5.0)
    except Exception:
        await _pool.close()
        _pool = None
        log.error("❌ Пул создан, но запросы не проходят")
        raise

    log.info(f"✅ Пул готов за {time.perf_counter() - start:.3f} сек")


def get_pool() -> asyncpg.Pool:
    if _pool is None:
        raise RuntimeError("БД не инициализирована. Вызови porster.init() сначала.")
    return _pool


async def close() -> None:
    global _pool
    if _pool is not None:
        await _pool.close()
        _pool = None
        log.info("PostgreSQL пул закрыт")


# ==========================================
# USERS
# ==========================================

async def register_user(tg_id: int, username: str | None) -> asyncpg.Record:
    """Upsert пользователя. Идемпотентно."""
    async with get_pool().acquire() as conn:
        return await conn.fetchrow(
            """
            INSERT INTO users (tg_id, username)
            VALUES ($1, $2)
            ON CONFLICT (tg_id) DO UPDATE
                SET username = COALESCE(EXCLUDED.username, users.username)
            RETURNING id, tg_id, username, is_blocked, created_at
            """,
            tg_id, username,
        )


async def get_user_by_tg(tg_id: int) -> asyncpg.Record | None:
    async with get_pool().acquire() as conn:
        return await conn.fetchrow(
            "SELECT * FROM users WHERE tg_id = $1", tg_id
        )


async def block_user(tg_id: int, blocked: bool = True) -> None:
    async with get_pool().acquire() as conn:
        await conn.execute(
            "UPDATE users SET is_blocked = $1 WHERE tg_id = $2",
            blocked, tg_id,
        )


async def get_all_users() -> list[asyncpg.Record]:
    async with get_pool().acquire() as conn:
        return await conn.fetch("SELECT * FROM users ORDER BY created_at DESC")



# ==========================================
# SEARCHES
# ==========================================

async def get_active_searches() -> list[asyncpg.Record]:
    """Получить активные поиски вместе с владельцами."""
    async with get_pool().acquire() as conn:
        return await conn.fetch(
            """
            SELECT s.id AS search_id, s.url, u.tg_id
            FROM searches s
            JOIN users u ON u.id = s.user_id
            WHERE s.is_active = TRUE
            ORDER BY s.id
            """
        )
    
async def add_search(user_id: int, url: str) -> int:
    """Вставляет поиск по user_id, возвращает id."""
    async with get_pool().acquire() as conn:
        row = await conn.fetchrow(
            """
            INSERT INTO searches (user_id, url)
            VALUES ($1, $2)
            ON CONFLICT (user_id, url) DO UPDATE SET is_active = TRUE
            RETURNING id
            """,
            user_id, url,
        )
        return row["id"]


async def add_search_mvp(tg_id: int, url: str, username: str | None = None) -> int:
    """
    MVP-путь: регает юзера (upsert) и добавляет поиск в одной транзакции.
    Без проверки подписки — пробный период появится позже.
    """
    async with get_pool().acquire() as conn:
        async with conn.transaction():
            user = await conn.fetchrow(
                """
                INSERT INTO users (tg_id, username)
                VALUES ($1, $2)
                ON CONFLICT (tg_id) DO UPDATE
                    SET username = COALESCE(EXCLUDED.username, users.username)
                RETURNING id
                """,
                tg_id, username,
            )
            row = await conn.fetchrow(
                """
                INSERT INTO searches (user_id, url)
                VALUES ($1, $2)
                ON CONFLICT (user_id, url) DO UPDATE SET is_active = TRUE
                RETURNING id
                """,
                user["id"], url,
            )
            return row["id"]


async def count_active_searches(user_id: int) -> int:
    async with get_pool().acquire() as conn:
        return await conn.fetchval(
            "SELECT COUNT(*) FROM searches WHERE user_id = $1 AND is_active = TRUE",
            user_id,
        )


async def get_user_searches(user_id: int) -> list[asyncpg.Record]:
    async with get_pool().acquire() as conn:
        return await conn.fetch(
            """
            SELECT id, url, is_active, created_at
            FROM searches
            WHERE user_id = $1 AND is_active = TRUE
            ORDER BY created_at DESC
            """,
            user_id,
        )


async def delete_search(user_id: int, search_id: int) -> bool:
    """
    Мягкое удаление поиска.
    Деактивирует только поиск, принадлежащий указанному пользователю.
    История уведомлений сохраняется.
    """
    async with get_pool().acquire() as conn:
        deleted_id = await conn.fetchval(
            """
            UPDATE searches
            SET is_active = FALSE
            WHERE id = $1
              AND user_id = $2
              AND is_active = TRUE
            RETURNING id
            """,
            search_id,
            user_id,
        )

    return deleted_id is not None


# BASELINE: первый успешный обход search_id.
# Таблица notifications одновременно хранит обработанные объявления
# и служит признаком того, что первоначальная загрузка уже выполнялась.
# Если первый обход вернул 0 объявлений, записываем служебный маркер:
# иначе пустая таблица не отличалась бы от ещё не проверенного поиска.

_BASELINE_EMPTY_MARKER = "__AVITO_MONITOR_BASELINE_EMPTY__"


async def has_search_baseline(search_id: int) -> bool:
    """Проверяет, проходил ли поиск первоначальную загрузку."""
    async with get_pool().acquire() as conn:
        return bool(await conn.fetchval(
            """
            SELECT EXISTS (
                SELECT 1
                FROM notifications
                WHERE search_id = $1
            )
            """,
            search_id,
        ))


async def mark_baseline(search_id: int, avito_ids: list[str]) -> int:
    """Сохраняет ID объявлений первого обхода без отправки уведомлений.

    Если объявлений нет, сохраняет служебный маркер в notifications.
    Это позволяет отличить пустой первый обход от ещё не проверенного
    поиска без новых столбцов или таблиц.

    ON CONFLICT делает операцию идемпотентной. Возвращает число
    фактически вставленных строк.
    """
    # Убираем пустые и повторяющиеся ID, сохраняя исходный порядок.
    ids = list(dict.fromkeys(
        str(avito_id).strip()
        for avito_id in avito_ids
        if avito_id and str(avito_id).strip()
        and str(avito_id).strip() != _BASELINE_EMPTY_MARKER
    ))

    # Пустой результат тоже должен фиксировать завершение baseline.
    if not ids:
        ids = [_BASELINE_EMPTY_MARKER]

    async with get_pool().acquire() as conn:
        result = await conn.execute(
            """
            INSERT INTO notifications
                (search_id, avito_id, title, price, url)
            SELECT $1, unnest($2::text[]), '', '', ''
            ON CONFLICT (search_id, avito_id) DO NOTHING
            """,
            search_id, ids,
        )

    parts = result.split()
    return int(parts[-1]) if parts and parts[-1].isdigit() else 0



# ==========================================
# NOTIFICATIONS
# ==========================================

async def create_notification(
    search_id: int, avito_id: str, title: str, price: str, url: str
) -> asyncpg.Record | None:
    async with get_pool().acquire() as conn:
        return await conn.fetchrow(
            """
            INSERT INTO notifications (search_id, avito_id, title, price, url)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (search_id, avito_id) DO NOTHING
            RETURNING *
            """,
            search_id, avito_id, title, price, url,
        )


# [PATCH 2] DELTA-фильтр: что из текущей выдачи ещё не обработано.
# notifications используется как «seen + sent» вместе: baseline пишет
# туда пустые строки, отправка — с реальными полями.

async def filter_new_candidates(
    search_id: int,
    avito_ids: list[str],
) -> set[str]:
    """Возвращает подмножество avito_ids, которых НЕТ в notifications.

    Один SELECT. Используется в monitor.py: отсеивает всё, что уже
    когда-либо обработано (baseline / отправлено / seen).
    """
    if not avito_ids:
        return set()
    async with get_pool().acquire() as conn:
        rows = await conn.fetch(
            """
            SELECT avito_id FROM notifications
            WHERE search_id = $1 AND avito_id = ANY($2::text[])
            """,
            search_id, avito_ids,
        )
    excluded = {r["avito_id"] for r in rows}
    return set(avito_ids) - excluded


async def add_processed_bulk(
    search_id: int,
    avito_ids: list[str],
) -> int:
    """Bulk INSERT в notifications без отправки (для «старых» карточек).

    Идемпотентно. Возвращает число вставленных строк.
    """
    if not avito_ids:
        return 0
    async with get_pool().acquire() as conn:
        result = await conn.execute(
            """
            INSERT INTO notifications
                (search_id, avito_id, title, price, url)
            SELECT $1, unnest($2::text[]), '', '', ''
            ON CONFLICT (search_id, avito_id) DO NOTHING
            """,
            search_id, avito_ids,
        )
        parts = result.split()
        return int(parts[-1]) if parts and parts[-1].isdigit() else 0


async def get_search_items(search_id: int, limit: int = 5) -> list[asyncpg.Record]:
    """Возвращает историю реальных объявлений, без baseline-записей."""
    async with get_pool().acquire() as conn:
        return await conn.fetch(
            """
            SELECT title, price, url, sent_at
            FROM notifications
            WHERE search_id = $1
              AND avito_id <> $2
              AND (
                  BTRIM(COALESCE(title, '')) <> ''
                  OR BTRIM(COALESCE(price, '')) <> ''
                  OR BTRIM(COALESCE(url, '')) <> ''
              )
            ORDER BY sent_at DESC
            LIMIT $3
            """,
            search_id, _BASELINE_EMPTY_MARKER, limit,
        )


# ==========================================
# PROXIES
# ==========================================

async def add_proxies(candidates: list[str], added_by: int) -> int:
    """Вставляет прокси, пропускает дубликаты. Возвращает число вставленных."""
    if not candidates:
        return 0
    async with get_pool().acquire() as conn:
        result = await conn.execute(
            """
            INSERT INTO proxies (proxy, added_by)
            SELECT unnest($1::text[]), $2
            ON CONFLICT (proxy) DO NOTHING
            """,
            candidates, added_by,
        )
        parts = result.split()
        return int(parts[-1]) if parts and parts[-1].isdigit() else 0


async def proxy_stats() -> dict:
    """total / free / busy (busy = NOT is_free)."""
    async with get_pool().acquire() as conn:
        row = await conn.fetchrow(
            """
            SELECT COUNT(*) AS total,
                   COUNT(*) FILTER (WHERE is_free = TRUE) AS free,
                   COUNT(*) FILTER (WHERE is_free = FALSE) AS busy
            FROM proxies
            """
        )
        return {"total": row["total"], "free": row["free"], "busy": row["busy"]}


async def get_free_proxies(limit: int = 50) -> list[str]:
    async with get_pool().acquire() as conn:
        rows = await conn.fetch(
            "SELECT proxy FROM proxies WHERE is_free = TRUE ORDER BY id LIMIT $1",
            limit,
        )
        return [r["proxy"] for r in rows]


# ==========================================
# PROXY_USAGE (минимально, для парсера в будущем)
# ==========================================

async def record_proxy_request(proxy_id: int, search_id: int) -> None:
    """Фиксирует запрос через прокси (счётчик для окон)."""
    async with get_pool().acquire() as conn:
        await conn.execute(
            """
            INSERT INTO proxy_usage (proxy_id, search_id)
            VALUES ($1, $2)
            """,
            proxy_id, search_id,
        )


async def get_proxy_usage(proxy_id: int, search_id: int) -> asyncpg.Record | None:
    async with get_pool().acquire() as conn:
        return await conn.fetchrow(
            """
            SELECT * FROM proxy_usage
            WHERE proxy_id = $1 AND search_id = $2
            ORDER BY window_start DESC
            LIMIT 1
            """,
            proxy_id, search_id,
        )


# ==========================================
# TARIFFS
# ==========================================

async def get_tariff_by_id(tariff_id: int) -> asyncpg.Record | None:
    async with get_pool().acquire() as conn:
        return await conn.fetchrow(
            "SELECT * FROM tariffs WHERE id = $1", tariff_id
        )


async def get_tariff_by_price(price, currency: str) -> asyncpg.Record | None:
    async with get_pool().acquire() as conn:
        return await conn.fetchrow(
            """
            SELECT * FROM tariffs
            WHERE price = $1 AND currency = $2
            ORDER BY id
            LIMIT 1
            """,
            price, currency,
        )


async def get_active_tariffs() -> list[asyncpg.Record]:
    async with get_pool().acquire() as conn:
        return await conn.fetch(
            """
            SELECT id, name, duration_days, price, currency, max_searches, description
            FROM tariffs
            WHERE is_active = TRUE
            ORDER BY duration_days
            """
        )


# ==========================================
# USER_SUBSCRIPTIONS
# ==========================================

async def get_active_subscription(user_id: int) -> asyncpg.Record | None:
    async with get_pool().acquire() as conn:
        return await conn.fetchrow(
            """
            SELECT us.id, us.tariff_id, us.start_date, us.end_date, us.status,
                   t.name AS tariff_name, t.max_searches, t.duration_days
            FROM user_subscriptions us
            JOIN tariffs t ON t.id = us.tariff_id
            WHERE us.user_id = $1
              AND us.status = 'active'
              AND us.end_date > NOW()
            ORDER BY us.end_date DESC
            LIMIT 1
            """,
            user_id,
        )


async def create_subscription(
    user_id: int, tariff_id: int, duration_days: int
) -> asyncpg.Record:
    async with get_pool().acquire() as conn:
        return await conn.fetchrow(
            """
            INSERT INTO user_subscriptions (user_id, tariff_id, start_date, end_date, status)
            VALUES ($1, $2, NOW(), NOW() + make_interval(days => $3), 'active')
            RETURNING *
            """,
            user_id, tariff_id, duration_days,
        )


async def expire_old_subscriptions() -> int:
    async with get_pool().acquire() as conn:
        result = await conn.execute(
            """
            UPDATE user_subscriptions
            SET status = 'expired'
            WHERE status = 'active' AND end_date < NOW()
            """
        )
        parts = result.split()
        count = int(parts[-1]) if parts and parts[-1].isdigit() else 0
        if count:
            log.info(f"Помечено {count} просроченных подписок")
        return count


# ==========================================
# PAYMENTS
# ==========================================

async def create_payment(
    user_id: int, amount, currency: str, payment_system: str
) -> asyncpg.Record:
    async with get_pool().acquire() as conn:
        external_id = f"pay_{uuid.uuid4().hex}"
        return await conn.fetchrow(
            """
            INSERT INTO payments (user_id, amount, currency, payment_system, external_id, status)
            VALUES ($1, $2, $3, $4, $5, 'pending')
            RETURNING id, external_id, amount, currency, status
            """,
            user_id, amount, currency, payment_system, external_id,
        )


async def get_payment_by_external_id(external_id: str) -> asyncpg.Record | None:
    async with get_pool().acquire() as conn:
        return await conn.fetchrow(
            "SELECT * FROM payments WHERE external_id = $1", external_id
        )


async def mark_payment_success(payment_id: int) -> None:
    async with get_pool().acquire() as conn:
        await conn.execute(
            "UPDATE payments SET status = 'success' WHERE id = $1",
            payment_id,
        )


async def link_payment_to_subscription(payment_id: int, subscription_id: int) -> None:
    async with get_pool().acquire() as conn:
        await conn.execute(
            "UPDATE payments SET subscription_id = $1 WHERE id = $2",
            subscription_id, payment_id,
        )


# ==========================================
# STATS
# ==========================================

async def get_system_stats() -> dict:
    """Счётчики для /stats. Ключи под то, что читает админ-хендлер."""
    async with get_pool().acquire() as conn:
        users = await conn.fetchval("SELECT COUNT(*) FROM users")
        subs_active = await conn.fetchval(
            "SELECT COUNT(*) FROM user_subscriptions WHERE status = 'active' AND end_date > NOW()"
        )
        searches_active = await conn.fetchval(
            "SELECT COUNT(*) FROM searches WHERE is_active = TRUE"
        )
        proxies_total = await conn.fetchval("SELECT COUNT(*) FROM proxies")
        proxies_free = await conn.fetchval(
            "SELECT COUNT(*) FROM proxies WHERE is_free = TRUE"
        )
        return {
            "users_total": users,
            "subs_active": subs_active,
            "searches_active": searches_active,
            "proxies_free": proxies_free,
            "proxies_total": proxies_total,
        }
