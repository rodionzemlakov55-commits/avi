import os
import warnings
from pathlib import Path

import yaml
from dotenv import load_dotenv

# .env и config.yaml лежат рядом с этим файлом
BASE_DIR = Path(__file__).parent

load_dotenv(BASE_DIR / ".env")

with open(BASE_DIR / "CONFIG.YAML", "r", encoding="utf-8") as f:
    _cfg = yaml.safe_load(f)


def _require_env(name: str) -> str:
    value = os.getenv(name)
    if not value:
        raise RuntimeError(f"❌ Переменная {name} не задана в {BASE_DIR / '.env'}")
    return value


# --- Секреты из .env ---
TG_TOKEN = _require_env("TG_TOKEN")
POSTGRES_DSN = _require_env("POSTGRES_DSN")
CRYPTOPAY_API_TOKEN = _require_env("CRYPTOPAY_API_TOKEN")
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379")

# ADMIN_ID=123456789 или ADMIN_ID=123,456
ADMIN_IDS: set[int] = set()
for _part in os.getenv("ADMIN_ID", "").split(","):
    _part = _part.strip()
    if not _part:
        continue
    try:
        ADMIN_IDS.add(int(_part))
    except ValueError:
        warnings.warn(f"⚠️ Невалидный ADMIN_ID проигнорирован: {_part!r}")


# --- Настройки из config.yaml ---
ENVIRONMENT = _cfg["environment"]
IS_TESTNET = ENVIRONMENT == "test"

LOG_PATH = _cfg["logging"]["log_path"]
DETECTOR_INTERVAL_SEC = _cfg["detector"]["interval_sec"]

POSTGRES_MIN_POOL = _cfg["postgres"]["min_pool_size"]
POSTGRES_MAX_POOL = _cfg["postgres"]["max_pool_size"]

REDIS_DB = _cfg["redis"]["db"]

CRYPTOPAY_TESTNET_URL = _cfg["cryptopay"]["testnet_url"]
CRYPTOPAY_MAINNET_URL = _cfg["cryptopay"]["mainnet_url"]
PENDING_PAYMENT_TTL = _cfg["cryptopay"]["pending_payment_ttl"]

SUBSCRIPTION_PLANS = _cfg["subscription"]["plans"]
BOT_USERNAME = _cfg["bot"]["username"]

CRYPTOPAY_API_URL = CRYPTOPAY_TESTNET_URL if IS_TESTNET else CRYPTOPAY_MAINNET_URL
# --- Мониторинг Avito ---
MONITOR_CHECK_INTERVAL_SEC     = _cfg["monitor"]["check_interval_sec"]
MONITOR_SCRAPE_TIMEOUT_SEC     = _cfg["monitor"]["scrape_timeout_sec"]
MONITOR_MIN_AGE_SEC            = _cfg["monitor"]["min_age_sec"]
MONITOR_SEEN_LIMIT             = _cfg["monitor"]["seen_limit"]
MONITOR_SEARCH_PAUSE_SEC       = _cfg["monitor"]["search_pause_sec"]
MONITOR_RATE_LIMIT_BACKOFF_SEC = _cfg["monitor"]["rate_limit_backoff_sec"]