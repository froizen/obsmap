# versão exata da base (atualizada pelo Dependabot, ver .github/dependabot.yml)
FROM python:3.12.15-slim-trixie AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-deps . \
    && useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin obsmap \
    && mkdir -p /data && chown obsmap:obsmap /data && chmod 700 /data

USER 10001

ENV OBSMAP_DATA_DIR=/data
EXPOSE 8000

# Escutar em 0.0.0.0 exige TLS: ou --ssl-certfile/--ssl-keyfile, ou um proxy TLS na frente
# com OBSMAP_BEHIND_PROXY=true e OBSMAP_FORWARDED_ALLOW_IPS=<IP do proxy>. Sem isso, não sobe.
CMD ["obsmap", "serve", "--host", "0.0.0.0", "--port", "8000"]
