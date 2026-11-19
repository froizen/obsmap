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

# Escutar em 0.0.0.0 exige TLS: ou --ssl-certfile/--ssl-keyfile, ou um proxy TLS na frente
# com MAPA_BEHIND_PROXY=true e MAPA_FORWARDED_ALLOW_IPS=<IP do proxy>. Sem isso, não sobe.
CMD ["mapainfra", "serve", "--host", "0.0.0.0", "--port", "8000"]
