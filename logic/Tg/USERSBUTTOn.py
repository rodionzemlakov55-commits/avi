"""Пользовательские хэндлеры Telegram-бота (MVP).

В этой версии нет тарифов и проверки подписки: пользователь добавляет
поиски через add_search_mvp, просматривает их и может удалить свой поиск.
По вопросам доступа, помощи и сотрудничества бот направляет к администратору.
"""

from __future__ import annotations

import html

from aiogram import F, Router
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import (
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    KeyboardButton,
    Message,
    ReplyKeyboardMarkup,
)

from logic.Parser.link import normalize_url
from system.Bd import oberkared
from system.Logger import get_logger

router = Router()
log = get_logger(__name__)

ADMIN_USERNAME = "fostraze"
ADMIN_URL = f"https://t.me/{ADMIN_USERNAME}"


# ==========================================
# FSM-СОСТОЯНИЯ
# ==========================================

class SearchStates(StatesGroup):
    waiting_avito_url = State()


# ==========================================
# КЛАВИАТУРЫ
# ==========================================

def main_menu() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="🔍 Добавить поиск", callback_data="find_start")],
            [InlineKeyboardButton(text="📂 Мои поиски", callback_data="my_searches")],
            [InlineKeyboardButton(text="👤 Связаться с администратором", callback_data="admin_contact")],
            [InlineKeyboardButton(text="🤝 Сотрудничество", callback_data="partners")],
        ]
    )


def start_inline_menu() -> InlineKeyboardMarkup:
    return main_menu()


def bottom_keyboard() -> ReplyKeyboardMarkup:
    return ReplyKeyboardMarkup(
        keyboard=[
            [KeyboardButton(text="🔍 Добавить поиск"), KeyboardButton(text="📂 Мои поиски")],
            [KeyboardButton(text="👤 Администратор")],
        ],
        resize_keyboard=True,
        is_persistent=True,
    )


def back_menu() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="◀️ Главное меню", callback_data="menu")],
            [InlineKeyboardButton(text="👤 Написать администратору", url=ADMIN_URL)],
        ]
    )


def contact_admin_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="💬 Написать администратору", url=ADMIN_URL)],
            [InlineKeyboardButton(text="◀️ Главное меню", callback_data="menu")],
        ]
    )


def search_detail_keyboard(search_id: int) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="🗑 Удалить этот поиск", callback_data=f"search_delete:{search_id}")],
            [InlineKeyboardButton(text="📂 К моим поискам", callback_data="my_searches")],
            [InlineKeyboardButton(text="👤 Нужна помощь? Написать админу", url=ADMIN_URL)],
        ]
    )


def confirm_delete_keyboard(search_id: int) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [InlineKeyboardButton(text="✅ Да, удалить", callback_data=f"search_delete_confirm:{search_id}")],
            [InlineKeyboardButton(text="↩️ Нет, оставить", callback_data=f"search_delete_cancel:{search_id}")],
        ]
    )


def _build_searches_view(searches: list[dict]) -> tuple[str, InlineKeyboardMarkup]:
    if not searches:
        text = (
            "📂 Здесь пока пусто — у тебя ещё нет сохранённых поисков.\n\n"
            "Добавь ссылку на результаты поиска Авито, и я начну отслеживать новые объявления."
        )
        keyboard = InlineKeyboardMarkup(
            inline_keyboard=[
                [InlineKeyboardButton(text="➕ Добавить первый поиск", callback_data="find_start")],
                [InlineKeyboardButton(text="👤 Задать вопрос админу", url=ADMIN_URL)],
                [InlineKeyboardButton(text="◀️ Главное меню", callback_data="menu")],
            ]
        )
        return text, keyboard

    rows: list[list[InlineKeyboardButton]] = []
    for search in searches:
        search_id = int(search["id"])
        url = str(search.get("url") or "")
        short_url = url if len(url) <= 32 else f"…{url[-29:]}"
        rows.append(
            [
                InlineKeyboardButton(
                    text=f"🔗 {short_url}",
                    callback_data=f"search:{search_id}",
                )
            ]
        )

    rows.extend(
        [
            [InlineKeyboardButton(text="➕ Добавить ещё поиск", callback_data="find_start")],
            [InlineKeyboardButton(text="👤 Написать администратору", url=ADMIN_URL)],
            [InlineKeyboardButton(text="◀️ Главное меню", callback_data="menu")],
        ]
    )
    return "📂 Твои поиски\n\nВыбери нужный, чтобы посмотреть объявления или удалить его:", InlineKeyboardMarkup(inline_keyboard=rows)


# ==========================================
# ВСПОМОГАТЕЛЬНОЕ
# ==========================================

async def _safe_edit_or_send(
    message: Message,
    text: str,
    kb: InlineKeyboardMarkup,
    parse_mode: str | None = None,
) -> None:
    try:
        await message.edit_text(text, reply_markup=kb, parse_mode=parse_mode)
    except Exception:
        # Например, сообщение нельзя редактировать или оно было отправлено давно.
        await message.answer(text, reply_markup=kb, parse_mode=parse_mode)


async def _prompt_search(message: Message, state: FSMContext) -> None:
    await state.set_state(SearchStates.waiting_avito_url)
    await _safe_edit_or_send(
        message,
        "🔍 Давай добавим поиск!\n\n"
        "Пришли ссылку на страницу результатов Авито с нужными фильтрами.\n"
        "Лучше включить сортировку по дате — так новые объявления будет проще отслеживать.\n\n"
        "Например: https://www.avito.ru/moskva/avtomobili",
        back_menu(),
    )


async def _show_search_detail(call: CallbackQuery, search_id: int) -> None:
    """Показывает поиск только его владельцу, вместе с кнопкой удаления."""
    user_searches = await oberkared.get_user_searches(call.from_user.id)
    search = next(
        (item for item in user_searches if int(item["id"]) == search_id),
        None,
    )
    if search is None:
        await call.answer("Этот поиск не найден или уже удалён.", show_alert=True)
        return

    items = await oberkared.get_search_items(search_id, limit=5)
    if not items:
        text = (
            "📌 Поиск сохранён, но объявлений пока нет.\n\n"
            "Как только мониторинг найдёт подходящие объявления, они появятся здесь.\n"
            "Здесь же ты можешь удалить этот поиск."
        )
    else:
        lines = ["📌 <b>Последние найденные объявления:</b>"]
        for item in items:
            title = html.escape(str(item.get("title") or "Объявление без названия"))
            price = html.escape(str(item.get("price") or "Цена не указана"))
            url = html.escape(str(item.get("url") or ""), quote=True)
            if url:
                lines.append(f"• {title}\n💰 {price} ₽\n🔗 <a href=\"{url}\">Открыть объявление</a>")
            else:
                lines.append(f"• {title}\n💰 {price}")
        text = "\n\n".join(lines) + "\n\nМожешь оставить поиск или удалить его кнопкой ниже."

    await _safe_edit_or_send(
        call.message,
        text,
        search_detail_keyboard(search_id),
        parse_mode="HTML",
    )
    await call.answer()


async def _refresh_searches_after_delete(call: CallbackQuery) -> None:
    searches = await oberkared.get_user_searches(call.from_user.id)
    text, keyboard = _build_searches_view(searches)
    await _safe_edit_or_send(call.message, "✅ Поиск удалён.\n\n" + text, keyboard)


# ==========================================
# БАЗОВЫЕ КОМАНДЫ И МЕНЮ
# ==========================================

@router.message(F.text == "/start")
async def cmd_start(message: Message, state: FSMContext) -> None:
    await state.clear()
    first_name = html.escape(message.from_user.first_name or "друг")
    welcome_text = (
        f"👋 Привет, {first_name}! Рад тебя видеть.\n\n"
        "Я помогаю следить за новыми объявлениями на Авито и присылаю подходящие варианты прямо сюда.\n\n"
        "Добавь ссылку на поиск, а если понадобится помощь, захочешь обсудить доступ или сотрудничество — "
        f"просто напиши администратору: @{ADMIN_USERNAME}."
    )
    await message.answer(welcome_text, reply_markup=start_inline_menu())
    await message.answer("С чего начнём? 👇", reply_markup=bottom_keyboard())


@router.callback_query(F.data == "menu")
async def cb_menu(call: CallbackQuery, state: FSMContext) -> None:
    await state.clear()
    await _safe_edit_or_send(
        call.message,
        "🏠 Главное меню\n\nВыбирай, что будем делать:",
        main_menu(),
    )
    await call.answer()


@router.callback_query(F.data == "admin_contact")
@router.message(F.text == "👤 Администратор")
async def contact_admin(event: Message | CallbackQuery, state: FSMContext) -> None:
    await state.clear()
    text = (
        "👋 Нужна помощь или есть вопрос?\n\n"
        "Напиши администратору — он подскажет по работе сервиса, доступу и любым вопросам.\n"
        "По сотрудничеству тоже смело обращайся!"
    )
    if isinstance(event, CallbackQuery):
        await _safe_edit_or_send(event.message, text, contact_admin_keyboard())
        await event.answer()
    else:
        await event.answer(text, reply_markup=contact_admin_keyboard())


@router.callback_query(F.data == "partners")
async def cb_partners(call: CallbackQuery) -> None:
    text = (
        "🤝 Хочешь сотрудничать или обсудить партнёрство?\n\n"
        "Будем рады знакомству! Напиши администратору — обсудите идеи и условия напрямую."
    )
    await _safe_edit_or_send(call.message, text, contact_admin_keyboard())
    await call.answer()


@router.callback_query(F.data == "help")
async def cb_help(call: CallbackQuery) -> None:
    text = (
        "🆘 Нужна помощь?\n\n"
        "Напиши администратору — поможем разобраться с добавлением поиска, уведомлениями "
        "или любым другим вопросом."
    )
    await _safe_edit_or_send(call.message, text, contact_admin_keyboard())
    await call.answer()


# ==========================================
# ДОБАВЛЕНИЕ ПОИСКА (MVP, БЕЗ ТАРИФОВ)
# ==========================================

@router.callback_query(F.data == "find_start")
async def cb_find(call: CallbackQuery, state: FSMContext) -> None:
    await _prompt_search(call.message, state)
    await call.answer()


@router.message(F.text == "🔍 Добавить поиск")
async def btn_find(message: Message, state: FSMContext) -> None:
    await _prompt_search(message, state)


@router.message(SearchStates.waiting_avito_url, F.text)
async def handle_link(message: Message, state: FSMContext) -> None:
    raw_url = (message.text or "").strip()
    if not raw_url:
        await message.answer("Ссылка пустая 🙈 Пришли, пожалуйста, ссылку на поиск Авито.", reply_markup=back_menu())
        return

    normalized_url = normalize_url(raw_url)
    if not normalized_url:
        await message.answer(
            "Кажется, это не ссылка на Авито.\n\n"
            "Проверь её и пришли ссылку вида https://www.avito.ru/...",
            reply_markup=back_menu(),
        )
        return

    tg_id = message.from_user.id
    username = message.from_user.username

    try:
        # MVP-фасад сам регистрирует пользователя и сохраняет поиск в porster.
        search_id = await oberkared.add_search_mvp(tg_id, normalized_url, username)
        await state.clear()
        await message.answer(
            f"✅ Отлично! Поиск добавлен (ID: {search_id}).\n\n"
            "Мониторинг подхватит его в ближайшем цикле. Когда появятся подходящие объявления, "
            "я пришлю тебе уведомление.\n\n"
            "Посмотреть или удалить поиск можно в разделе «Мои поиски».",
            reply_markup=InlineKeyboardMarkup(
                inline_keyboard=[
                    [InlineKeyboardButton(text="📂 Открыть мои поиски", callback_data="my_searches")],
                    [InlineKeyboardButton(text="👤 Написать администратору", url=ADMIN_URL)],
                ]
            ),
        )
    except Exception:
        log.exception("Failed to save Avito search: tg_id=%s", tg_id)
        await message.answer(
            "😕 Не получилось сохранить поиск. Попробуй ещё раз чуть позже.\n"
            "Если ошибка повторится, напиши администратору — поможем!",
            reply_markup=contact_admin_keyboard(),
        )


# ==========================================
# МОИ ПОИСКИ
# ==========================================

@router.callback_query(F.data == "my_searches")
@router.message(F.text == "📂 Мои поиски")
async def show_my_searches(
    event: Message | CallbackQuery,
    state: FSMContext,
) -> None:
    await state.clear()
    try:
        searches = await oberkared.get_user_searches(event.from_user.id)
        text, keyboard = _build_searches_view(searches)
        if isinstance(event, CallbackQuery):
            await _safe_edit_or_send(event.message, text, keyboard)
            await event.answer()
        else:
            await event.answer(text, reply_markup=keyboard)
    except Exception:
        log.exception("show_my_searches failed: tg_id=%s", event.from_user.id)
        error_text = "Не удалось загрузить список поисков. Попробуй ещё раз или напиши администратору."
        if isinstance(event, CallbackQuery):
            await event.answer(error_text, show_alert=True)
        else:
            await event.answer(error_text, reply_markup=contact_admin_keyboard())


@router.callback_query(F.data.startswith("search:"))
async def cb_search_detail(call: CallbackQuery) -> None:
    try:
        search_id = int(call.data.split(":", 1)[1])
        await _show_search_detail(call, search_id)
    except (TypeError, ValueError):
        await call.answer("Некорректный номер поиска.", show_alert=True)
    except Exception:
        log.exception("cb_search_detail failed")
        await call.answer("Не получилось открыть поиск. Попробуй ещё раз.", show_alert=True)


# ==========================================
# УДАЛЕНИЕ ПОИСКА С ПОДТВЕРЖДЕНИЕМ
# ==========================================

@router.callback_query(F.data.startswith("search_delete:"))
async def cb_search_delete(call: CallbackQuery) -> None:
    try:
        search_id = int(call.data.split(":", 1)[1])
        user_searches = await oberkared.get_user_searches(call.from_user.id)
        owns_search = any(int(search["id"]) == search_id for search in user_searches)
        if not owns_search:
            await call.answer("Поиск не найден или у тебя нет к нему доступа.", show_alert=True)
            return

        await _safe_edit_or_send(
            call.message,
            "⚠️ Удалить этот поиск?\n\n"
            "Мониторинг по нему будет остановлен. Это действие нельзя отменить.",
            confirm_delete_keyboard(search_id),
        )
        await call.answer()
    except (TypeError, ValueError):
        await call.answer("Некорректный номер поиска.", show_alert=True)
    except Exception:
        log.exception("cb_search_delete failed")
        await call.answer("Не получилось подготовить удаление. Напиши администратору.", show_alert=True)


@router.callback_query(F.data.startswith("search_delete_cancel:"))
async def cb_search_delete_cancel(call: CallbackQuery) -> None:
    try:
        search_id = int(call.data.split(":", 1)[1])
        await _show_search_detail(call, search_id)
    except (TypeError, ValueError):
        await call.answer("Некорректный номер поиска.", show_alert=True)
    except Exception:
        log.exception("cb_search_delete_cancel failed")
        await call.answer("Не получилось вернуться к поиску.", show_alert=True)


@router.callback_query(F.data.startswith("search_delete_confirm:"))
async def cb_search_delete_confirm(call: CallbackQuery) -> None:
    try:
        search_id = int(call.data.split(":", 1)[1])
        # Метод фасада обязан проверить владельца и удалить/деактивировать только этот поиск.
        deleted = await oberkared.delete_search(call.from_user.id, search_id)
        if not deleted:
            await call.answer("Поиск не найден или уже удалён.", show_alert=True)
            return

        log.info("search deleted: tg_id=%s search_id=%s", call.from_user.id, search_id)
        await call.answer("Поиск удалён ✅")
        await _refresh_searches_after_delete(call)
    except (TypeError, ValueError):
        await call.answer("Некорректный номер поиска.", show_alert=True)
    except Exception:
        log.exception(
            "cb_search_delete_confirm failed: tg_id=%s data=%s",
            call.from_user.id,
            call.data,
        )
        await call.answer(
            "Не удалось удалить поиск. Возможно, метод удаления ещё не добавлен в базу. Напиши администратору.",
            show_alert=True,
        )