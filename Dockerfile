# EDL Feed Console, local edition, as a container.
#   docker compose up -d --build        (see docker-compose.yml and the README)
FROM python:3.12-slim

# SAML single sign-on needs one extra package. Build with INSTALL_SAML=true to include it.
ARG INSTALL_SAML=false

WORKDIR /app
COPY requirements-saml.txt ./
RUN if [ "$INSTALL_SAML" = "true" ]; then pip install --no-cache-dir -r requirements-saml.txt; fi

COPY server.py policy.json ./
COPY edl ./edl
COPY web ./web

# Runs as an unprivileged user; everything it stores is under /data.
RUN useradd --system --uid 10001 --no-create-home edl \
    && mkdir /data && chown edl /data
USER edl
VOLUME /data

ENV EDL_DATA_DIR=/data \
    EDL_PORT=8766 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1
EXPOSE 8766 8767

# The sign-in page needs no session and no data, so it shows the console is answering.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ['EDL_PORT'] + '/login', timeout=4)"

# Inside a container the console has to listen on every interface, and no browser looks
# local to it; docker-compose.yml publishes the console port to the host machine only.
ENTRYPOINT ["python3", "server.py", "--host", "0.0.0.0", "--allow-remote-setup"]
