# Barden DashDB — frontend React/Vite + coletor Python read-only.
FROM node:24-bookworm-slim AS frontend
WORKDIR /build
ARG VITE_BASE_PATH=/
ENV VITE_BASE_PATH=${VITE_BASE_PATH}
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY tsconfig.json vite.config.ts index.html ./
COPY src ./src
COPY public ./public
RUN npm run build

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/dashdb/service \
    STATE_DIRECTORY=/var/lib/dashdb \
    CREDENTIALS_DIRECTORY=/etc/dashdb \
    STATIC_DIRECTORY=/opt/dashdb/dist \
    ALLOWED_NETWORKS=127.0.0.0/8,172.16.0.0/12,10.0.0.0/8,192.168.0.0/16,::1/128
WORKDIR /opt/dashdb
COPY service/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY service/ ./service/
COPY --from=frontend /build/dist ./dist
RUN useradd --system --create-home --uid 10001 dashdb && mkdir -p /var/lib/dashdb && chown -R dashdb:dashdb /var/lib/dashdb
USER dashdb
EXPOSE 8088
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8088/api/health?source=vision', timeout=4).read()" || exit 1
CMD ["uvicorn", "app:app", "--app-dir", "/opt/dashdb/service", "--host", "0.0.0.0", "--port", "8088", "--no-access-log"]
