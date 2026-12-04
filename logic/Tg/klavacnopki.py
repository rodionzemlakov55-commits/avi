"""Хэндлеры пользователя."""
from aiogram import Router, F
from aiogram.types import (
    Message, 
    CallbackQuery, 
    InlineKeyboardMarkup, 
    InlineKeyboardButton,
    ReplyKeyboardMarkup, 
    KeyboardButton
)

from system.Bd import oberkared
from system.Logger import get_logger

router = Router()
log = get_logger(__name__)


# ==========================================
# КЛАВИАТУРЫ
# ==========================================

def main_menu() -> InlineKeyboardMarkup:
    """Инлайн-меню (прикрепляется к сообщению)."""
    return InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="📋 Подписка", callback_data="subscription_stub")],
        [InlineKeyboardButton(text="🔍 Найти", callback_data="find_start")],
        [InlineKeyboardButton(text="📂 Мои поиски", callback_data="my_searches")],
    ])


def back_menu() -> InlineKeyboardMarkup:
    """Кнопка 'Назад' для инлайн-меню."""
    return InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="◀️ Назад", callback_data="menu")]
    ])


def bottom_keyboard() -> ReplyKeyboardMarkup:
    """Нижняя клавиатура (вместо поля ввода)."""
    return ReplyKeyboardMarkup(
        keyboard=[
            [KeyboardButton(text="🔍 Мои поиски"), KeyboardButton(text="⭐ Подписки")],
            [KeyboardButton(text="💎 Моя подписка"), KeyboardButton(text="🏷 Промокод")]
        ],
        resize_keyboard=True # Делает кнопки аккуратными (не на весь экран)
    )


# ==========================================
# БАЗОВЫЕ КОМАНДЫ И ИНЛАЙН-ХЕНДЛЕРЫ
# ==========================================

@router.message(F.text == "/start")
async def cmd_start(message: Message) -> None:
    try:
        await oberkared.get_or_create_user(message.from_user.id)
        # Отправляем сообщение с инлайн-кнопками и прикрепляем нижнюю клавиатуру
        await message.answer("Главное меню:", reply_markup=main_menu())
        await message.answer("Используйте кнопки ниже для навигации:", reply_markup=bottom_keyboard())
    except Exception:
        log.exception("cmd_start failed")


@router.callback_query(F.data == "menu")
async def cb_menu(call: CallbackQuery) -> None:
    await call.message.edit_text("Главное меню:", reply_markup=main_menu())


@router.callback_query(F.data == "subscription_stub")
async def cb_subscription(call: CallbackQuery) -> None:
    await call.message.edit_text("Раздел в разработке.", reply_markup=back_menu())


@router.callback_query(F.data == "find_start")
async def cb_find(call: CallbackQuery) -> None:
    await call.message.edit_text(
        "Отправьте ссылку на результаты поиска Авито (сортировка по дате).",
        reply_markup=back_menu(),
    )


@router.message(F.text.startswith("http"))
async def handle_link(message: Message) -> None:
    try:
        url = message.text.strip()
        if "avito.ru" not in url:
            await message.answer("Похоже, это не ссылка Авито. Попробуйте ещё раз.")
            return
        await oberkared.add_search(message.from_user.id, url)
        await message.answer("✅ Поиск добавлен. Парсер скоро проверит.", reply_markup=back_menu())
    except Exception:
        log.exception("handle_link failed")


@router.callback_query(F.data == "my_searches")
async def cb_my_searches(call: CallbackQuery) -> None:
    try:
        searches = await oberkared.get_user_searches(call.from_user.id, limit=3)
        if not searches:
            await call.message.edit_text("У вас пока нет поисков.", reply_markup=back_menu())
            return
        kb = [
            [InlineKeyboardButton(
                text=f"avito.ru · {s['url'][-6:]}",
                callback_data=f"search:{s['id']}",
            )]
            for s in searches
        ]
        kb.append([InlineKeyboardButton(text="◀️ Назад", callback_data="menu")])
        await call.message.edit_text(
            "Ваши поиски:",
            reply_markup=InlineKeyboardMarkup(inline_keyboard=kb),
        )
    except Exception:
        log.exception("cb_my_searches failed")


@router.callback_query(F.data.startswith("search:"))
async def cb_search_detail(call: CallbackQuery) -> None:
    try:
        search_id = int(call.data.split(":", 1)[1])
        items = await oberkared.get_search_items(search_id, limit=5)
        if not items:
            await call.message.edit_text(
                "Парсер ещё ничего не нашёл по этому поиску.",
                reply_markup=back_menu(),
            )
            return
        text = "\n\n".join(
            f"• {it['title']} — {it['price']}₽\n{it['url']}" for it in items
        )
        await call.message.edit_text(text, reply_markup=back_menu())
    except Exception:
        log.exception("cb_search_detail failed")


# ==========================================
# ХЕНДЛЕРЫ ДЛЯ НИЖНЕЙ КЛАВИАТУРЫ (ReplyKeyboard)
# ==========================================

@router.message(F.text == "🔍 Мои поиски")
async def btn_my_searches(message: Message) -> None:
    """Обработка нижней кнопки 'Мои поиски'."""
    try:
        searches = await oberkared.get_user_searches(message.from_user.id, limit=3)
        if not searches:
            await message.answer("У вас пока нет настроенных поисков.", reply_markup=bottom_keyboard())
            return
        
        kb = [
            [InlineKeyboardButton(
                text=f"avito.ru · {s['url'][-6:]}",
                callback_data=f"search:{s['id']}",
            )]
            for s in searches
        ]
        await message.answer("Ваши поиски:", reply_markup=InlineKeyboardMarkup(inline_keyboard=kb))
    except Exception:
        log.exception("btn_my_searches failed")


@router.message(F.text == "⭐ Подписки")
async def btn_subscriptions(message: Message) -> None:
    """Обработка нижней кнопки 'Подписки'."""
    await message.answer("Раздел подписок в разработке.", reply_markup=bottom_keyboard())


@router.message(F.text == "💎 Моя подписка")
async def btn_my_subscription(message: Message) -> None:
    """Обработка нижней кнопки 'Моя подписка'."""
    await message.answer("Информация о вашей подписке.", reply_markup=bottom_keyboard())


@router.message(F.text == "🏷 Промокод")
async def btn_promo(message: Message) -> None:
    """Обработка нижней кнопки 'Промокод'."""
    await message.answer("Введите ваш промокод:", reply_markup=bottom_keyboard())


# ==========================================
# ДОПОЛНИТЕЛЬНЫЕ ИНЛАЙН-ХЕНДЛЕРЫ (СО СКРИНШОТОВ)
# ==========================================

@router.callback_query(F.data == "add_search")
async def cb_add_search(call: CallbackQuery) -> None:
    """Обработка инлайн-кнопки '+ Добавить поиск'."""
    await call.message.edit_text(
        "Отправьте ссылку на результаты поиска Авито (сортировка по дате).",
        reply_markup=back_menu()
    )


@router.callback_query(F.data == "inline_my_sub")
async def cb_inline_my_sub(call: CallbackQuery) -> None:
    """Обработка инлайн-кнопки 'Моя подписка' (внутри сообщения)."""
    await call.message.edit_text(
        "Информация о подписке...",
        reply_markup=back_menu()
    )


@router.callback_query(F.data == "inline_promo")
async def cb_inline_promo(call: CallbackQuery) -> None:
    """Обработка инлайн-кнопки 'Промокод' (внутри сообщения)."""
    await call.message.edit_text(
        "Введите промокод:",
        reply_markup=back_menu()
    )