# Base images are pinned by digest; CI's Trivy scan says when to bump them.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS backend

WORKDIR /app

# WeasyPrint runtime libs (pango/cairo/gdk-pixbuf) for F17 PDF reports. The
# upgrade applies Debian security fixes published since the base image was
# built (the pinned digest otherwise freezes them out until the next bump).
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends \
        libpango-1.0-0 \
        libpangoft2-1.0-0 \
        libcairo2 \
        libgdk-pixbuf-2.0-0 \
        libffi8 \
        shared-mime-info \
        fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

# Install from the hashed lockfile, not the ranges in requirements.txt: ranges
# let a rebuild silently pick up new transitive releases (kombu 5.7 vs redis<6
# crash-looped the worker). --require-hashes also rejects tampered wheels.
COPY requirements.lock ./
RUN pip install --no-cache-dir --require-hashes -r requirements.lock

COPY backend/ backend/
COPY migrations/ migrations/
COPY docker/entrypoint.sh /usr/local/bin/uvt-entrypoint
RUN chmod +x /usr/local/bin/uvt-entrypoint

# /app is root-owned, so the app user could not create its instance folder and
# every runtime write (report exports, logos, attachments) failed. Pre-create
# it owned by app; a named volume mounted here inherits that ownership.
RUN useradd --no-log-init --create-home app \
    && mkdir -p /app/instance \
    && chown app:app /app/instance
USER app

ENV FLASK_APP=backend.uvt_app:create_app

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:5000/api/health')"

ENTRYPOINT ["/usr/local/bin/uvt-entrypoint"]

# gthread, not the default sync worker.
#
# /api/notifications/stream is a Server-Sent Events endpoint and the frontend
# opens one per authenticated session. A *sync* worker is occupied for the
# whole life of that connection, so with --workers 4 the fourth open tab took
# the entire service offline — including /api/health, which then made Docker
# restart the container in a loop.
#
# gthread gives 4 x 25 = 100 concurrent connections. gevent would scale
# further, but psycopg3 blocks the event loop during queries unless the driver
# is made cooperative too, so threads are the correct trade here: they handle
# blocking I/O natively and need no driver changes. The per-user stream cap in
# backend/live_notifications.py keeps one client from consuming the pool.
CMD ["gunicorn", \
     "--bind", "0.0.0.0:5000", \
     "--worker-class", "gthread", \
     "--workers", "4", \
     "--threads", "25", \
     "--timeout", "120", \
     "--graceful-timeout", "30", \
     "--keep-alive", "5", \
     "--access-logfile", "-", \
     "backend.uvt_app:create_app()"]


FROM nginx:1.31-alpine@sha256:25a0ee122bb000ec1286aa01f6dd34c8e01fb1a2c730e723398c513093cdc2c8 AS frontend

# Alpine security fixes published since the base image was built.
RUN apk upgrade --no-cache

# Only what the browser loads — not tests/ or package.json, which COPY
# frontend/ used to publish in the web root.
COPY frontend/index.html frontend/favicon.ico /usr/share/nginx/html/
COPY frontend/assets/ /usr/share/nginx/html/assets/
COPY frontend/src/ /usr/share/nginx/html/src/
# A template the image's entrypoint renders at start (see the file's resolver
# comment). The filter keeps envsubst away from nginx's own $variables.
COPY docker/nginx.conf /etc/nginx/templates/default.conf.template
ENV UVT_BACKEND_URL=http://backend:5000 \
    NGINX_ENTRYPOINT_LOCAL_RESOLVERS=1 \
    NGINX_ENVSUBST_FILTER="^(UVT_BACKEND_URL|NGINX_LOCAL_RESOLVERS)$"

EXPOSE 5173
