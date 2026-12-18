FROM python:3.12-slim

WORKDIR /app

ENV PIP_DEFAULT_TIMEOUT=120 PIP_RETRIES=10

# ===== ФИКС: xvfb + xauth (для xvfb-run) + libatomic1 (для node) + git/ca-certificates для Avito-Parser =====
RUN apt-get update && apt-get install -y --no-install-recommends \
    xvfb \
    xauth \
    libatomic1 \
    git \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt requirements.txt
RUN sed -i 's/^\xEF\xBB\xBF//' requirements.txt 2>/dev/null || true && \
    sed -i 's/^\xFF\xFE//' requirements.txt 2>/dev/null || true && \
    sed -i 's/^\xFE\xFF//' requirements.txt 2>/dev/null || true && \
    tr -d '\r\0' < requirements.txt > requirements.txt.tmp && mv requirements.txt.tmp requirements.txt 2>/dev/null || true
RUN cat requirements.txt && echo '--- Requirements.txt содержимое выше ---'

RUN set -e && \
    pip_install_retry() { \
        pkg="$1"; attempt=1; \
        while [ "$attempt" -le 3 ]; do \
            if pip install --no-cache-dir "$pkg"; then return 0; fi; \
            echo "WARNING: pip install failed for $pkg (attempt $attempt/3), retry in 10s..."; \
            attempt=$((attempt + 1)); \
            [ "$attempt" -le 3 ] && sleep 10; \
        done; \
        return 1; \
    } && \
    echo 'Начинаем установку зависимостей из requirements.txt...' && \
    if [ ! -f requirements.txt ] || [ ! -s requirements.txt ]; then \
        echo 'WARNING: requirements.txt пуст или не существует'; \
    else \
        while IFS= read -r line || [ -n "$line" ]; do \
            [ -z "$line" ] && continue; \
            line=$(echo "$line" | sed 's/^\xEF\xBB\xBF//' | sed 's/^\xFF\xFE//' | sed 's/^\xFE\xFF//' | tr -d '\r\0' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'); \
            [ -z "$line" ] && continue; \
            case "$line" in \
              \#*) continue ;; \
            esac; \
            echo "=== Устанавливаем: $line ===" && \
            if echo "$line" | grep -qiE '^(sqlite3|json|os|sys|time|datetime|re|random|math|logging|asyncio|collections|itertools|functools|operator|pathlib|urllib|http|socket|ssl|hashlib|base64|uuid|threading|multiprocessing|queue|concurrent|subprocess|shutil|tempfile|pickle|copy|weakref|gc|ctypes|struct|array|binascii|codecs|encodings|locale|gettext|argparse|configparser|csv|io|textwrap|string|unicodedata|readline|rlcompleter)$'; then \
                echo "ℹ️  Пропускаем встроенный модуль Python: $line"; \
                continue; \
            fi && \
            if echo "$line" | grep -qiE '(python-dotenv|tgcrypto).*=='; then \
                if ! pip_install_retry "$line"; then \
                    echo "WARNING: Не удалось установить $line"; \
                    pkg_name=$(echo "$line" | sed 's/[<>=!].*//' | xargs); \
                    pip_install_retry "$pkg_name" || echo "WARNING: Не удалось установить $pkg_name"; \
                fi; \
            else \
                if ! pip_install_retry "$line"; then \
                    echo "ERROR: Не удалось установить $line" && exit 1; \
                fi; \
            fi; \
        done < requirements.txt; \
    fi && \
    echo 'Установка завершена'

RUN python -c 'from aiogram.client.default import DefaultBotProperties; print("✅ aiogram 3.x")' 2>/dev/null || true

# ===== Интеграция внешнего репозитория Avito-Parser =====
RUN pip install --no-cache-dir uv && \
    git clone https://github.com/mickberrad659-sketch/Avito-Parser.git /opt/Avito-Parser && \
    cd /opt/Avito-Parser && \
    if [ -f pyproject.toml ]; then \
        uv pip install --system .; \
    elif [ -f requirements.txt ]; then \
        pip install --no-cache-dir -r requirements.txt; \
    else \
        echo "WARNING: Avito-Parser: не найден pyproject.toml или requirements.txt"; \
    fi
ENV PYTHONPATH="/opt/Avito-Parser:${PYTHONPATH}"

# ===== Chromium для Playwright =====
RUN playwright install chromium

RUN pip cache purge || true

# ===== 2-й apt-get: Chromium-deps =====
RUN apt-get update && apt-get install -y --no-install-recommends \
    wget curl gnupg ca-certificates fonts-liberation \
    libasound2 libatk-bridge2.0-0 libatk1.0-0 libc6 libcairo2 libcups2 \
    libdbus-1-3 libexpat1 libfontconfig1 libgbm1 libgcc1 libglib2.0-0 \
    libgtk-3-0 libnspr4 libnss3 libpango-1.0-0 libpangocairo-1.0-0 \
    libstdc++6 libx11-6 libx11-xcb1 libxcb1 libxcomposite1 libxcursor1 \
    libxdamage1 libxext6 libxfixes3 libxi6 libxrandr2 libxrender1 \
    libxss1 libxtst6 lsb-release xdg-utils unzip \
    && rm -rf /var/lib/apt/lists/*

ENV DISPLAY=:99

RUN python -c 'import dotenv' 2>/dev/null || pip install --no-cache-dir "python-dotenv>=1.0.0"

COPY . .

ENV DATA_DIR=/app/data
RUN mkdir -p /app/data && chmod 777 /app/data

CMD ["sh", "-c", "xvfb-run -a python -u run.py 2>&1"]
