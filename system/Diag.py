"""Диагностика: не засоряет бизнес-логику. Всё внутри.

Использование — 1 строка на место:
    from system import Diag
    Diag.req("scrape", url, headers)         # cookies.py — снимок запроса
    Diag.exception("scrape", exc, url)       # cookies.py — тело 403 + цепочка
    Diag.cookies(COOKIES_FILE, force=True)   # cookies.py — снимок cookies.json
    Diag.transport(client)                   # cookies.py — что внутри transport
    await Diag.html(page, "goto_failed")     # refresh_cookies.py — HTML при провале
    await Diag.proxies(porster)              # refresh_cookies.py — read-only кол-во
    Diag.setup()                             # main.py — снимок на старте

Всё через отдельный logger "diag" (префикс [DIAG]).
JSONL: DIAG_JSONL=1 включает запись в /app/data/diag/events.jsonl (нужен shell).
Выключить: DIAG_ENABLED=0.
"""

import json
import os
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from system.Logger import get_logger

log = get_logger("diag")

DIAG_ENABLED = os.getenv("DIAG_ENABLED", "1") == "1"
DIAG_JSONL = os.getenv("DIAG_JSONL", "0") == "1"
DATA_DIR = Path(os.getenv("DATA_DIR", "/app/data"))
DIAG_DIR = DATA_DIR / "diag"
_PREFIX = "[DIAG]"
_MIN_INTERVAL = 30.0
_last: dict[tuple[str, str], float] = {}
_counts: Counter = Counter()
_setup_done = False


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%S")


def _emit(event: str, line: str, key: str = "", force: bool = False) -> None:
    if not DIAG_ENABLED:
        return
    k = (event, key)
    if not force:
        now = time.monotonic()
        if now - _last.get(k, 0.0) < _MIN_INTERVAL:
            return
        _last[k] = now
    _counts[event] += 1
    log.warning("%s %s: %s", _PREFIX, event, line)
    if DIAG_JSONL:
        try:
            DIAG_DIR.mkdir(parents=True, exist_ok=True)
            with (DIAG_DIR / "events.jsonl").open("a", encoding="utf-8") as f:
                f.write(json.dumps(
                    {"ts": _now(), "event": event, "key": key, "line": line},
                    ensure_ascii=False,
                ) + "\n")
        except Exception:
            pass


# ===== REQUEST =====

def req(event: str, url: str, headers: dict | None = None) -> None:
    """Снимок исходящего запроса. Cookie — только длина, не значения."""
    h = headers or {}
    ck = h.get("Cookie", "") or ""
    _emit(f"req:{event}", (
        f"{str(url)[:140]} | "
        f"cookie_n={ck.count('; ') + 1 if ck else 0} cookie_len={len(ck)} | "
        f"ua={(h.get('User-Agent') or '')[:35]!r} "
        f"ref={(h.get('referer') or h.get('Referer') or '')!r} "
        f"xmob={h.get('Sec-CH-UA-Mobile')!r} "
        f"xplat={h.get('Sec-CH-UA-Platform')!r}"
    ), key=str(url)[:80])


# ===== EXCEPTION + BODY =====

def _extract_body(obj, max_len: int = 2000) -> str | None:
    """Достать текст из response/body-like объекта."""
    for attr in ("text", "content", "body", "data"):
        try:
            v = getattr(obj, attr, None)
            if v is None:
                continue
            if isinstance(v, bytes):
                try:
                    v = v.decode("utf-8", errors="replace")
                except Exception:
                    continue
            if isinstance(v, str) and v:
                return v[:max_len]
        except Exception:
            continue
    return None


def _looks_like_body(s: str) -> bool:
    if not isinstance(s, str) or len(s) < 50:
        return False
    if "Async HTTP request failed" in s or "RuntimeError(" in s:
        return False
    low = s.lower()
    return any(m in low for m in (
        "<html", "<!doctype", "доступ", "робот", "captcha", "challenge",
        "forbidden", "too many", "rate limit", '{"',
    ))
def exception(event: str, exc: BaseException, url: str | None = None) -> None:
    """Логирует цепочку исключений + пытается достать тело ответа 403/439."""
    chain = []
    body_found = None
    cur = exc
    seen = set()

    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        head = f"{type(cur).__name__}({str(cur)[:150]})"

        attrs = []
        for a in ("status", "status_code", "response", "resp", "body", "text"):
            try:
                v = getattr(cur, a, None)
            except Exception:
                continue
            if v is None:
                continue
            if isinstance(v, (int, str, bool)):
                attrs.append(f"{a}={str(v)[:120]!r}")
                if a in ("body", "text") and _looks_like_body(str(v)) and body_found is None:
                    body_found = str(v)[:2000]
            else:
                # response-like object
                try:
                    st = getattr(v, "status_code", None) or getattr(v, "status", None)
                    if st is not None:
                        attrs.append(f"{a}.status={st}")
                except Exception:
                    pass
                b = _extract_body(v)
                if b and _looks_like_body(b) and body_found is None:
                    body_found = b
                    attrs.append(f"{a}.body=YES({len(b)})")

        # body в args (например, SDK положил текст ответа в args)
        if body_found is None:
            for arg in getattr(cur, "args", ()):
                if isinstance(arg, str) and _looks_like_body(arg):
                    body_found = arg[:2000]
                    attrs.append("arg.body=YES")
                    break

        if attrs:
            head += " attrs=[" + ", ".join(attrs) + "]"
        chain.append(head)

        cur = getattr(cur, "__cause__", None) or getattr(cur, "__context__", None)

    url_suffix = f" url={str(url)[:120]}" if url else ""
    _emit(f"exc:{event}",
          f"chain={' ⟵ '.join(chain)}{url_suffix}",
          key=str(url)[:80] if url else "")

    if body_found:
        _emit(f"exc_body:{event}", body_found, key=str(url)[:80] if url else "")
    else:
        _emit(f"exc_body:{event}",
              "not found in exception chain — SDK не приложил response к ошибке",
              key=str(url)[:80] if url else "")


# ===== COOKIES.JSON =====

def cookies(path: Path | None = None, force: bool = False) -> None:
    """Снимок cookies.json: количество, домены, имена (без значений)."""
    p = path or (DATA_DIR / "cookies.json")
    if not p.exists():
        _emit("cookies", f"missing {p}", force=force)
        return
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:
        _emit("cookies", f"parse error: {e}", force=force)
        return
    if not isinstance(data, list):
        _emit("cookies", f"not list: {type(data).__name__}", force=force)
        return
    domains = Counter(c.get("domain") or "?" for c in data)
    _emit("cookies", (
        f"total={len(data)} domains={dict(domains)} "
        f"names={[c.get('name') for c in data[:25]]}"
    ), force=force)


# ===== TRANSPORT INTROSPECTION =====

def transport(client, force: bool = True) -> None:
    """Снимок атрибутов transport — чтобы понять, где сидит HTTP-сессия."""
    t = getattr(client, "transport", None)
    if t is None:
        _emit("transport", "no client.transport", force=force)
        return
    info = {}
    for a in dir(t):
        if a.startswith("__"):
            continue
        try:
            v = getattr(t, a)
        except Exception as e:
            info[a] = f"ERR:{type(e).__name__}"
            continue
        if callable(v):
            info[a] = "callable"
        elif isinstance(v, (str, int, float, bool, type(None))):
            info[a] = v
        else:
            info[a] = type(v).__name__
    _emit("transport", str(info), force=force)


# ===== PAGE / HTML (Playwright) =====

async def html(page, reason: str) -> None:
    """Снимок страницы при провале: title, url, длина, первые 2 KB."""
    try:
        title = await page.title()
    except Exception:
        title = "?"
    try:
        content = await page.content()
    except Exception as e:
        _emit("html", f"{reason}: content failed: {e}")
        return
    _emit("html", f"{reason} title={title!r} url={page.url} len={len(content)}")
    _emit("html_head", f"{reason} head={content[:2000]!r}")


# ===== PROXIES (read-only) =====

async def proxies(porster) -> None:
    """Read-only снимок БД прокси. НЕ вызывает get_free_proxies (нет мутаций)."""
    try:
        if getattr(porster, "_pool", None) is None:
            await porster.init()
    except Exception as e:
        _emit("proxies", f"init failed: {e}")
        return

    # пробуем разные имена таблиц — какое первое сработает
    for table in ("proxies", "proxy", "avito_proxies", "proxy_pool"):
        try:
            total = await porster._pool.fetchval(f"SELECT COUNT(*) FROM {table}")
        except Exception:
            continue
        free = "?"
        try:
            free = await porster._pool.fetchval(
                f"SELECT COUNT(*) FROM {table} WHERE is_free = true"
            )
        except Exception:
            pass
        _emit("proxies", f"table={table} total={total} free={free}")
        return

    _emit("proxies",
          "таблица прокси не найдена — смотри имя в system/Bd/porster.py")


# ===== SETUP / SUMMARY =====

def setup() -> None:
    """1 раз при старте бота. Снимает cookies.json сейчас."""
    global _setup_done
    if _setup_done:
        return
    _setup_done = True
    cookies(force=True)
    _emit("setup", f"enabled jsonl={DIAG_JSONL} diag_dir={DIAG_DIR}")


def summary() -> None:
    """Сводка: сколько каких событий было."""
    if not _counts:
        return
    _emit("summary", str(dict(_counts)), force=True)
