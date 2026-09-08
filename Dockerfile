# syntax=docker/dockerfile:1
#
# shadNet web frontend.
#
# This container shares the shadNet server's SQLite database on a volume,
# because the fork this was written against exposes no management API. That
# makes the uid below load-bearing: SQLite needs write access to the database
# file AND to its directory, for the -wal and -shm files. It must match the
# uid the shadnet container runs as, or every write will fail with
# "attempt to write a readonly database".

FROM python:3.13-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py config.py protocol.py store.py passwords.py security.py \
     views_public.py views_account.py views_admin.py admin_cli.py ./
COPY templates/ ./templates/
COPY static/ ./static/

# instance/ holds the generated session-signing key. Kept on a volume so a
# container restart does not sign everybody out.
RUN install -d /app/instance

ARG SHADNET_UID=10001
RUN useradd --system --uid "${SHADNET_UID}" --home /app --shell /usr/sbin/nologin shadnet \
    && chown -R shadnet:shadnet /app
USER shadnet

# Config comes entirely from the environment in a container; no webui.cfg is
# baked into the image. See docker-compose.yml for the variables.
ENV SHADNET_DB_PATH=/data/db/shadnet.db \
    SHADNET_SERVER_HOST=127.0.0.1 \
    SHADNET_SERVER_PORT=31313 \
    SHADNET_WEB_HOST=0.0.0.0 \
    SHADNET_WEB_PORT=8080

EXPOSE 8080

CMD ["python", "app.py"]
