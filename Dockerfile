# syntax=docker/dockerfile:1
#
# shadNet web frontend.
#
# The site talks to shadNet over its member and admin REST APIs and touches
# no database, so this container shares nothing with the server container --
# no volume, and no uid that has to match.

FROM python:3.13-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py api.py config.py security.py \
     views_public.py views_account.py views_admin.py ./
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
#
# SHADNET_WEB_HOST defaults to 0.0.0.0 because a container's own loopback is
# reachable by nothing at all. Under host networking -- which is what compose
# uses -- that makes it the whole of the exposure decision, so compose always
# sets it explicitly from WEB_BIND_HOST. Pass -e SHADNET_WEB_HOST=127.0.0.1
# if you start this image with a bare `docker run`.
#
# SHADNET_SERVER_HOST is deliberately absent: left unset, the site tells
# players whichever hostname they reached it on, which is correct without
# being configured and cannot go stale when a dynamic IP changes. Set it only
# when the game server is somewhere this website is not.
ENV SHADNET_MEMBER_API_URL=http://127.0.0.1:31360 \
    SHADNET_ADMIN_API_URL=http://127.0.0.1:31350 \
    SHADNET_SERVER_PORT=31313 \
    SHADNET_WEB_HOST=0.0.0.0 \
    SHADNET_WEB_PORT=8080

EXPOSE 8080

CMD ["python", "app.py"]
