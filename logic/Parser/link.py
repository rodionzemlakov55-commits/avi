"""Валидация и сохранение ссылок Авито (MVP версия)."""
from urllib.parse import urlparse, urlunparse, parse_qsl, urlencode

from system.Logger import get_logger
from system.Bd import porster  # Обращаемся напрямую, без лишних прослоек

log = get_logger(__name__)

ALLOWED_HOSTS = {"avito.ru", "www.avito.ru", "m.avito.ru"}
MAX_URL_LEN = 2000


def normalize_url(raw: str) -> str | None:
    """
    Приводит ссылку к каноничному виду или возвращает None, если ссылка невалидна.
    Убирает UTM-метки, якоря (#), приводит к https.
    """
    if not raw or not isinstance(raw, str):
        return None
    
    raw = raw.strip()
    if len(raw) > MAX_URL_LEN:
        return None
        
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
        
    try:
        p = urlparse(raw)
    except ValueError:
        return None
        
    if p.scheme not in ("http", "https"):
        return None
        
    host = (p.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        return None
        
    # Убираем UTM-мусор и якоря
    q = [
        (k, v) for k, v in parse_qsl(p.query, keep_blank_values=True)
        if not k.lower().startswith("utm_")
    ]
    clean = p._replace(query=urlencode(q), fragment="")
    return urlunparse(clean)


async def save_link(tg_id: int, raw_url: str, username: str | None = None) -> int:
    """
    MVP версия: валидирует URL, лениво регистрирует пользователя и сохраняет поиск.
    Проверки подписки и лимитов пока ОТКЛЮЧЕНЫ (будут добавлены на этапе v2).
    
    Возвращает: ID созданного (или обновленного) поиска.
    Бросает: ValueError, если URL не проходит валидацию.
    """
    url = normalize_url(raw_url)
    if not url:
        log.warning("Отклонена невалидная ссылка от tg_id=%s: %r", tg_id, raw_url)
        raise ValueError("Некорректная ссылка. Отправьте действительную ссылку на объявление Авито.")

    # 1. Ленивая регистрация: пользователь делает первое полезное действие -> регистрируем его
    await porster.register_user(tg_id, username)

    # 2. Сохраняем поиск напрямую в БД (без проверок подписки, пока она в разработке)
    search_id = await porster.add_search_mvp(tg_id, url)
    
    log.info("Ссылка успешно обработана: tg_id=%s, search_id=%s", tg_id, search_id)
    return search_id