FROM python:3.12-slim

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PIP_DEFAULT_TIMEOUT=120 \
    PIP_RETRIES=10 \
    DATA_DIR=/app/data

# ===== ПЕРВЫЙ apt-get: PostgreSQL + xvfb =====
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq-dev gcc python3-dev postgresql-client \
    xvfb \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt requirements.txt
RUN sed -i 's/^\xEF\xBB\xBF//' requirements.txt 2>/dev/null || true && \
    tr -d '\r\0' < requirements.txt > requirements.txt.tmp && mv requirements.txt.tmp requirements.txt 2>/dev/null || true
RUN cat requirements.txt && echo '--- Requirements.txt содержимое выше ---'

# ===== Установка Python-зависимостей (как было) =====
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
    if [ -f requirements.txt ] && [ -s requirements.txt ]; then \
        while IFS= read -r line || [ -n "$line" ]; do \
            [ -z "$line" ] && continue; \
            line=$(echo "$line" | tr -d '\r\0' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'); \
            [ -z "$line" ] && continue; \
            case "$line" in \#*) continue ;; esac; \
            if ! pip_install_retry "$line"; then \
                echo "ERROR: Не удалось установить $line" && exit 1; \
            fi; \
        done < requirements.txt; \
    fi

# ===== ВЕРНУЛ: 2-й apt-get с Chromium-deps (был в блоке Chrome) =====
RUN apt-get update && apt-get install -y --no-install-recommends \
    wget curl gnupg ca-certificates fonts-liberation \
    libasound2 libatk-bridge2.0-0 libatk1.0-0 libc6 libcairo2 libcups2 \
    libdbus-1-3 libexpat1 libfontconfig1 libgbm1 libgcc1 libglib2.0-0 \
    libgtk-3-0 libnspr4 libnss3 libpango-1.0-0 libpangocairo-1.0-0 \
    libstdc++6 libx11-6 libx11-xcb1 libxcb1 libxcomposite1 libxcursor1 \
    libxdamage1 libxext6 libxfixes3 libxi6 libxrandr2 libxrender1 \
    libxss1 libxtst6 lsb-release xdg-utils unzip \
    && rm -rf /var/lib/apt/lists/*

# ===== УБРАЛ: google-chrome-stable (300 MB) — Playwright не использует, ENOSPC =====
# RUN mkdir -p /etc/apt/keyrings ... google-chrome-stable ...

# ===== УБРАЛ: chromedriver (15 MB) — битый, Playwright не использует =====
# RUN CHROME_VERSION=... chromedriver ...

# ===== ВЕРНУЛ: ENV (безвредны) =====
ENV DISPLAY=:99
ENV CHROME_BIN=/usr/bin/google-chrome
ENV CHROMEDRIVER_PATH=/usr/local/bin/chromedriver

# ===== playwright install chromium (без --with-deps — deps уже в apt-get) =====
RUN playwright install chromium

RUN pip cache purge || true

COPY . .

RUN mkdir -p /app/data && chmod 777 /app/data

# ===== CMD: stderr → stdout (логи не пустые) =====
CMD ["sh", "-c", "xvfb-run -a python -u run.py 2>&1"]
