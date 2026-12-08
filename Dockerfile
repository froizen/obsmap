# versão exata da base (atualizada pelo Dependabot, ver .github/dependabot.yml).
# 3.12.16: correção de CVE crítica do 3.12.15, apontada pelo scan do workflow Imagem.
FROM python:3.12.16-slim-trixie AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

# Correções de segurança do Debian publicadas depois da imagem base (openssl, libc, zlib...).
# O workflow Imagem passa um valor novo a cada build: sem isso, esta camada vinha do cache do
# build e uma correção publicada depois dele não entrava (foi o que barrou a v0.5.0 no scan).
ARG SECURITY_UPDATES=local
RUN echo "atualizações de segurança: ${SECURITY_UPDATES}" \
    && apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
# o pip sai da imagem final: o painel não instala nada em execução (menos superfície)
RUN pip install --no-deps . \
    && python -m pip uninstall -y pip \
    && useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin obsmap \
    && mkdir -p /data && chown obsmap:obsmap /data && chmod 700 /data

USER 10001

ENV OBSMAP_DATA_DIR=/data
EXPOSE 8000

# Escutar em 0.0.0.0 exige TLS: ou --ssl-certfile/--ssl-keyfile, ou um proxy TLS na frente
# com OBSMAP_BEHIND_PROXY=true e OBSMAP_FORWARDED_ALLOW_IPS=<IP do proxy>. Sem isso, não sobe.
CMD ["obsmap", "serve", "--host", "0.0.0.0", "--port", "8000"]
