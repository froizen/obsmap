FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-deps . \
    && useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin mapa \
    && mkdir -p /data && chown mapa:mapa /data && chmod 700 /data

USER 10001

ENV MAPA_DATA_DIR=/data
EXPOSE 8000

# Atrás de um proxy TLS, ajuste --forwarded-allow-ips para o IP do proxy.
CMD ["uvicorn", "mapainfra.web.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
