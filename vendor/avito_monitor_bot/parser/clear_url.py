from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

# [PATCH A] slocation привязан к региону IP.
# Если aproxy выдаёт IP из Мурманска/Питера, а slocation=621540 (Москва) —
# Avito видит несоответствие региона и отвечает 429 на карточку.
# Убираем slocation: Avito возьмёт регион из IP.
_STRIP_PARAMS = (
    "context",
    "utm_source",
    "slocation",
)

# [PATCH B] s=104 — сортировка по свежести. Для листинга нужна,
# но в URL карточки она не влияет на содержимое и может быть
# привязана к сессии/источнику. Оставляем только для листингов.
_CARD_ONLY_STRIP = ("s",)


def clear_avito_url(raw_url: str) -> str:
    parsed = urlparse(raw_url)
    params = parse_qs(parsed.query)

    # Отрезаем мусорный контекст и метки приложений
    for key in _STRIP_PARAMS:
        params.pop(key, None)

    # [PATCH B] Для карточек (/<city>/<category>/<slug>_<id>)
    # s=104 не нужен. Для листингов (/all/... или /<city>/... без id)
    # оставляем — иначе Avito может отдать не тот порядок.
    path_lower = parsed.path.lower()
    is_card = "_" in path_lower and path_lower.rsplit("_", 1)[-1].isdigit()
    if is_card:
        for key in _CARD_ONLY_STRIP:
            params.pop(key, None)

    # Для листинга принудительно выставляем сортировку по свежести
    if not is_card:
        params["s"] = ["104"]

    # Собираем чистую строку обратно
    clean_query = urlencode(params, doseq=True)
    clean_url = urlunparse((
        parsed.scheme,
        parsed.netloc,
        parsed.path,
        parsed.params,
        clean_query,
        parsed.fragment,
    ))
    return clean_url
