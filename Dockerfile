# Single container with frontend + backend
# Build: docker build -t tracefinity .
# Run: docker run -p 3000:3000 -v ./data:/app/storage tracefinity
# Run as host user: docker run -p 3000:3000 -v ./data:/app/storage --user "$(id -u):$(id -g)" tracefinity
# NAS (Unraid/TrueNAS): docker run -p 3000:3000 -e PUID=99 -e PGID=100 -v ./data:/app/storage tracefinity

# Node 22 LTS. Keep the Debian release in step with the runtime stage below:
# the runtime copies this stage's node binary.
FROM node:22-trixie-slim AS frontend-build

RUN corepack enable pnpm

WORKDIR /frontend
COPY frontend/package.json frontend/pnpm-lock.yaml frontend/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY frontend/ ./
ENV NEXT_PUBLIC_API_URL=
ENV NEXT_TELEMETRY_DISABLED=1
RUN pnpm run build

FROM python:3.12-slim-trixie

# upgrade first so a rebuild picks up Debian security fixes newer than the base image
RUN apt-get update && \
    apt-get upgrade -y && \
    apt-get install -y \
    libgl1 \
    libsm6 \
    libxext6 \
    libxrender1 \
    libheif-dev \
    nginx \
    supervisor \
    git \
    gosu \
    rclone \
    && (apt-get install -y libglib2.0-0t64 2>/dev/null || apt-get install -y libglib2.0-0) \
    && rm -rf /var/lib/apt/lists/*

# Node 22 LTS from the official image; Debian's nodejs package is Node 20.
# Both stages are Debian trixie, so the binary's libc and libstdc++ match.
COPY --from=frontend-build /usr/local/bin/node /usr/local/bin/node
RUN node --version

WORKDIR /app

# backend
COPY backend/requirements.txt ./backend/
RUN pip install --no-cache-dir --upgrade pip
# cpu-only torch; its deps resolve from pypi below, since the cpu index lags (pillow, filelock)
RUN pip install --no-cache-dir --no-deps torch torchvision --index-url https://download.pytorch.org/whl/cpu
RUN pip install --no-cache-dir -r backend/requirements.txt

COPY backend/ ./backend/
# Build contexts can be extracted with a restrictive umask. The supervised
# backend runs as an unprivileged user and must be able to import its code.
RUN chmod -R a+rX /app/backend

# frontend (built)
COPY --from=frontend-build /frontend/.next ./.next
COPY --from=frontend-build /frontend/public ./public
COPY --from=frontend-build /frontend/package.json ./
COPY --from=frontend-build /frontend/node_modules ./node_modules

# storage directory
RUN mkdir -p /app/storage/uploads /app/storage/processed /app/storage/outputs

# non-root user (UID 1000). PUID/PGID env vars or --user flag can override.
RUN groupadd -r -g 1000 tracefinity && \
    useradd -r -u 1000 -g tracefinity -d /app -s /sbin/nologin tracefinity

# Bundle the paper detector and default local tracer. rembg verifies its downloads;
# pin SHA-256 as well because existing cache files are not checked by rembg.
RUN U2NET_HOME=/app/.u2net python -c "from rembg.sessions.u2netp import U2netpSession; from rembg.sessions.dis_general_use import DisSession; U2netpSession.download_models(); DisSession.download_models()" && \
    echo "309c8469258dda742793dce0ebea8e6dd393174f89934733ecc8b14c76f4ddd8  /app/.u2net/models/u2netp/u2netp.onnx" | sha256sum -c - && \
    echo "60920e99c45464f2ba57bee2ad08c919a52bbf852739e96947fbb4358c0d964a  /app/.u2net/models/isnet-general-use/isnet-general-use.onnx" | sha256sum -c - && \
    find /app/.u2net -type d -exec chmod 777 {} + && \
    find /app/.u2net -type f -exec chmod 644 {} +

# The upstream models are Apache-2.0; keep their license with the image.
COPY --chmod=644 MODEL-NOTICES.txt /app/model-licenses/NOTICE.txt
RUN cp /usr/share/common-licenses/Apache-2.0 /app/model-licenses/Apache-2.0.txt

# nginx: move pid and logs to /tmp so non-root can write them
RUN rm -f /etc/nginx/sites-enabled/default
COPY <<'NGINX_EOF' /etc/nginx/sites-enabled/tracefinity.conf
server {
    listen 3000;
    access_log /var/log/nginx/access.log;
    client_max_body_size 25m;

    # api + storage -> uvicorn (120s timeout for STL generation)
    location /api/ {
        proxy_pass http://127.0.0.1:8000;
        proxy_read_timeout 120s;
        proxy_connect_timeout 10s;
        proxy_send_timeout 30s;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }

    location /storage/ {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
    }

    # everything else -> next.js
    location / {
        proxy_pass http://127.0.0.1:3001;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
    }
}
NGINX_EOF

# nginx non-root: pid in /tmp, errors to stderr so supervisor passes them to the container log
RUN sed -i 's|pid /run/nginx.pid;|pid /tmp/nginx/nginx.pid;|' /etc/nginx/nginx.conf && \
    sed -i 's|^error_log .*;|error_log stderr;|' /etc/nginx/nginx.conf && \
    grep -q '^error_log stderr;' /etc/nginx/nginx.conf && \
    sed -i '/^user /d' /etc/nginx/nginx.conf

# supervisor config
COPY <<SUPERVISOR_EOF /etc/supervisor/conf.d/tracefinity.conf
[supervisord]
nodaemon=true
pidfile=/tmp/supervisor/supervisord.pid
logfile=/tmp/supervisor/supervisord.log
childlogdir=/tmp/supervisor

[program:nginx]
command=nginx -g "daemon off;"
autostart=true
autorestart=true
stdout_logfile=/dev/stdout
stdout_logfile_maxbytes=0
stderr_logfile=/dev/stderr
stderr_logfile_maxbytes=0

[program:backend]
command=uvicorn app.main:app --host 127.0.0.1 --port 8000
directory=/app/backend
environment=STORAGE_PATH="/app/storage"
autostart=true
autorestart=true
stdout_logfile=/dev/stdout
stdout_logfile_maxbytes=0
stderr_logfile=/dev/stderr
stderr_logfile_maxbytes=0

[program:frontend]
command=node_modules/.bin/next start
directory=/app
environment=PORT="3001",BACKEND_URL="http://127.0.0.1:8000"
autostart=true
autorestart=true
stdout_logfile=/dev/stdout
stdout_logfile_maxbytes=0
stderr_logfile=/dev/stderr
stderr_logfile_maxbytes=0
SUPERVISOR_EOF

# make all runtime-writable directories accessible to any UID
RUN chmod -R 777 /app/storage /app/.next && \
    chmod -R 777 /var/lib/nginx /var/log/nginx && \
    mkdir -p /tmp/nginx /tmp/supervisor && chmod 777 /tmp/nginx /tmp/supervisor

# entrypoint handles directory creation and privilege drop
COPY docker-entrypoint.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

# entrypoint tests (run with: docker run --rm --entrypoint sh <image> /app/tests/test_entrypoint.sh)
COPY tests/test_entrypoint.sh /app/tests/
RUN chmod +x /app/tests/test_entrypoint.sh

EXPOSE 3000

# version baked in by CI (release tag or dev-<sha>); "dev" for local builds
ARG APP_VERSION=dev
ENV APP_VERSION=${APP_VERSION}

ENV GEMINI_IMAGE_MODEL="gemini-3-pro-image-preview"
ENV STORAGE_PATH=/app/storage
ENV U2NET_HOME=/app/.u2net
ENV NUMBA_CACHE_DIR=/tmp/numba_cache
ENV HOME=/app

ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["supervisord", "-c", "/etc/supervisor/conf.d/tracefinity.conf"]
