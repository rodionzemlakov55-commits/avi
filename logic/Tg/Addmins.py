"""Хэндлеры администратора."""
from aiogram import Router, F
from aiogram.filters import Command
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import (
    Message,
    CallbackQuery,
    InlineKeyboardMarkup,
    InlineKeyboardButton,
)

from system.Bd.oberkared import (
    AdminFilter,
    admin_get_stats,
    admin_block_user,
    admin_list_tariffs,
    admin_grant_subscription,
    admin_add_proxies,
    admin_proxy_stats,
    admin_get_free_proxies,
    TariffNotFoundError,
    UserBlockedError,
)
from system.Logger import get_logger

log = get_logger(__name__)
router = Router()


# ==========================================
# FSM
# ==========================================

class AdminGrantStates(StatesGroup):
    waiting_tg_id = State()


# ==========================================
# ВСПОМОГАТЕЛЬНОЕ
# ==========================================

def _tariffs_keyboard(tg_id: int, tariffs: list[dict]) -> InlineKeyboardMarkup:
    """Кнопки выбора тарифа для выдачи подписки."""
    rows = []
    for t in tariffs:
        limit = "безлимит" if t["max_searches"] == -1 else f"{t['max_searches']} поисков"
        rows.append([InlineKeyboardButton(
            text=f"{t['name']} — {t['duration_days']} дн., {limit}",
            callback_data=f"grant_tariff:{tg_id}:{t['id']}",
        )])
    rows.append([InlineKeyboardButton(text="◀️ Отмена", callback_data="admin_cancel")])
    return InlineKeyboardMarkup(inline_keyboard=rows)


async def _show_tariffs_for_grant(
    message: Message, tg_id: int, state: FSMContext | None = None
) -> None:
    """Показывает тарифы для выдачи подписки пользователю tg_id."""
    try:
        tariffs = await admin_list_tariffs()
    except Exception:
        log.exception("admin_list_tariffs failed")
        await message.answer("❌ Ошибка при загрузке тарифов.")
        return

    if not tariffs:
        await message.answer("❌ Нет активных тарифов. Проверь таблицу `tariffs`.")
        return

    if state is not None:
        await state.clear()

    await message.answer(
        f"Выбери тариф для пользователя `{tg_id}`:",
        reply_markup=_tariffs_keyboard(tg_id, tariffs),
        parse_mode="Markdown",
    )


# ==========================================
# ГЛАВНОЕ МЕНЮ
# ==========================================

@router.message(AdminFilter(), Command("admin"))
async def cmd_admin(message: Message, state: FSMContext) -> None:
    """Главное меню админа."""
    await state.clear()
    kb = InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="➕ Выдать подписку", callback_data="admin_grant_start")],
    ])
    await message.answer(
        "🛠 **Панель администратора**\n\n"
        "📊 Статистика:\n"
        "  `/stats` — общая сводка по боту\n"
        "  `/block <tg_id>` — заблокировать пользователя\n\n"
        "💎 Подписки:\n"
        "  `/grant <tg_id>` — выдать подписку по тарифу\n"
        "  или кнопка «➕ Выдать подписку» ниже\n\n"
        "🌐 Прокси:\n"
        "  `/proxy <список>` — добавить прокси (через `;` или новую строку)\n"
        "  `/proxy_stats` — статистика прокси\n"
        "  `/proxy_list` — список свободных прокси",
        reply_markup=kb,
        parse_mode="Markdown",
    )


@router.callback_query(F.data == "admin_cancel", AdminFilter())
async def cb_admin_cancel(call: CallbackQuery, state: FSMContext) -> None:
    await state.clear()
    await call.message.edit_text("Отменено.")
    await call.answer()


# ==========================================
# СТАТИСТИКА
# ==========================================

@router.message(AdminFilter(), Command("stats"))
async def cmd_stats(message: Message) -> None:
    """Общая статистика системы (ключи совпадают с porster.get_system_stats)."""
    try:
        stats = await admin_get_stats()
        text = (
            "📊 **Статистика системы**\n\n"
            f"👥 Пользователей всего: {stats.get('users_total', 0)}\n"
            f"✅ Активных подписок: {stats.get('subs_active', 0)}\n"
            f"🔍 Активных поисков: {stats.get('searches_active', 0)}\n"
            f"🌐 Прокси: {stats.get('proxies_free', 0)} свободных / {stats.get('proxies_total', 0)} всего"
        )
        await message.answer(text, parse_mode="Markdown")
    except Exception as e:
        log.exception("Ошибка в /stats")
        await message.answer(f"❌ Ошибка получения статистики: {e}")


# ==========================================
# БЛОКИРОВКА
# ==========================================

@router.message(AdminFilter(), Command("block"))
async def cmd_block(message: Message) -> None:
    """Блокировка пользователя: /block 123456789"""
    parts = message.text.split()
    if len(parts) < 2:
        await message.answer("Использование: `/block <tg_id>`", parse_mode="Markdown")
        return
    try:
        tg_id = int(parts[1])
        await admin_block_user(tg_id)
        await message.answer(f"✅ Пользователь {tg_id} заблокирован.")
    except ValueError:
        await message.answer("❌ Некорректный tg_id. Должно быть число.")
    except Exception as e:
        log.exception("Ошибка в /block")
        await message.answer(f"❌ Ошибка: {e}")


# ==========================================
# ВЫДАЧА ПОДПИСКИ: команда
# ==========================================

@router.message(AdminFilter(), Command("grant"))
async def cmd_grant(message: Message, state: FSMContext) -> None:
    """Выдача подписки: /grant <tg_id> → выбор тарифа."""
    parts = message.text.split()
    if len(parts) < 2:
        await message.answer(
            "Использование: `/grant <tg_id>`\n"
            "Пример: `/grant 123456789`\n\n"
            "Дальше выберешь тариф кнопками.",
            parse_mode="Markdown",
        )
        return
    try:
        tg_id = int(parts[1])
    except ValueError:
        await message.answer("❌ Некорректный tg_id. Должно быть число.")
        return

    await _show_tariffs_for_grant(message, tg_id, state=None)


# ==========================================
# ВЫДАЧА ПОДПИСКИ: кнопка из /admin (FSM)
# ==========================================

@router.callback_query(F.data == "admin_grant_start", AdminFilter())
async def cb_admin_grant_start(call: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(AdminGrantStates.waiting_tg_id)
    await call.message.edit_text(
        "Введите `tg_id` пользователя, которому выдать подписку:\n"
        "Например: `123456789`",
        parse_mode="Markdown",
    )
    await call.answer()


@router.message(AdminGrantStates.waiting_tg_id, AdminFilter(), F.text)
async def msg_admin_grant_tg_id(message: Message, state: FSMContext) -> None:
    raw = (message.text or "").strip()
    try:
        tg_id = int(raw)
    except ValueError:
        await message.answer("❌ Некорректный tg_id. Введите число или /admin для отмены.")
        return

    await _show_tariffs_for_grant(message, tg_id, state=state)


# ==========================================
# ВЫДАЧА ПОДПИСКИ: callback выбора тарифа
# ==========================================

@router.callback_query(F.data.startswith("grant_tariff:"), AdminFilter())
async def cb_grant_tariff(call: CallbackQuery, state: FSMContext) -> None:
    try:
        _, tg_id_str, tariff_id_str = call.data.split(":")
        tg_id = int(tg_id_str)
        tariff_id = int(tariff_id_str)
    except (ValueError, AttributeError):
        await call.answer("❌ Некорректные данные кнопки.", show_alert=True)
        return

    try:
        sub = await admin_grant_subscription(tg_id, tariff_id)
        end_date = sub.get("end_date")
        await call.message.edit_text(
            f"✅ Пользователю `{tg_id}` выдана подписка.\n"
            f"Действует до: {end_date}",
            parse_mode="Markdown",
        )
        await call.answer("Подписка выдана")
    except TariffNotFoundError as e:
        await call.answer(f"❌ Тариф не найден: {e.reason}", show_alert=True)
    except UserBlockedError:
        await call.answer("❌ Пользователь заблокирован.", show_alert=True)
    except Exception:
        log.exception("cb_grant_tariff failed")
        await call.answer("⚠️ Ошибка при выдаче подписки.", show_alert=True)
    finally:
        await state.clear()


# ==========================================
# ПРОКСИ
# ==========================================

@router.message(AdminFilter(), Command("proxy"))
async def cmd_proxy(message: Message) -> None:
    """Добавление прокси: /proxy host:port:user:pass; host2:port2"""
    parts = message.text.split(maxsplit=1)
    if len(parts) < 2 or not parts[1].strip():
        await message.answer(
            "Использование:\n"
            "`/proxy host:port`\n"
            "`/proxy host:port:user:pass`\n"
            "Несколько — через `;` или с новой строки.",
            parse_mode="Markdown",
        )
        return

    payload = parts[1].replace(",", ";").replace("\n", ";")
    candidates = [p.strip() for p in payload.split(";") if p.strip()]

    if not candidates:
        await message.answer("Не найдено ни одного валидного прокси.")
        return

    try:
        added = await admin_add_proxies(candidates, added_by=message.from_user.id)
        skipped = len(candidates) - added
        await message.answer(
            f"✅ Добавлено: {added}\n"
            f"♻️ Пропущено (дубликаты/ошибки): {skipped}"
        )
    except Exception:
        log.exception("cmd_proxy failed")
        await message.answer("⚠️ Ошибка при добавлении прокси.")


@router.message(AdminFilter(), Command("proxy_stats"))
async def cmd_proxy_stats(message: Message) -> None:
    try:
        stats = await admin_proxy_stats()
        await message.answer(
            f"🌐 **Статистика прокси**\n\n"
            f"Всего: {stats['total']}\n"
            f"Свободных: {stats['free']}\n"
            f"Занятых: {stats['busy']}",
            parse_mode="Markdown",
        )
    except Exception:
        log.exception("cmd_proxy_stats failed")
        await message.answer("⚠️ Ошибка при получении статистики прокси.")


@router.message(AdminFilter(), Command("proxy_list"))
async def cmd_proxy_list(message: Message) -> None:
    try:
        proxies = await admin_get_free_proxies(limit=50)
    except Exception:
        log.exception("cmd_proxy_list failed")
        await message.answer("⚠️ Ошибка при получении списка прокси.")
        return

    if not proxies:
        await message.answer("Свободных прокси нет.")
        return

    text = "🌐 **Свободные прокси (первые 50):**\n\n" + "\n".join(
        f"`{p}`" for p in proxies[:50]
    )
    await message.answer(text, parse_mode="Markdown")