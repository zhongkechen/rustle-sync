FROM python:3.13-slim-bookworm AS build
WORKDIR /src/python
COPY python/pyproject.toml python/README.md python/LICENSE ./
COPY python/rustle_sync/ ./rustle_sync/
COPY resources/assets/ ./rustle_sync/assets/
COPY resources/sql/storage-v1.sql ./rustle_sync/state_schema.sql
COPY resources/sql/storage-v1-protected.sql ./rustle_sync/protected_schema.sql
COPY resources/sql/storage-v1-preflight.sql ./rustle_sync/protected_preflight.sql
COPY resources/tls/ffdhe2048.pem ./rustle_sync/ffdhe2048.pem
RUN python -m pip wheel --no-cache-dir --wheel-dir /wheels .

FROM python:3.13-slim-bookworm
ENV PYTHONUNBUFFERED=1
RUN --mount=type=bind,from=build,source=/wheels,target=/wheels \
    python -m pip install --no-cache-dir --no-index --find-links=/wheels rustle-sync
RUN useradd --uid 10001 --user-group --home-dir /data --no-create-home --shell /usr/sbin/nologin rustle \
    && install -d -o rustle -g rustle -m 0750 /data \
    && install -d -m 0755 /config \
    && printf '{}\n' > /config/rustle-sync.json \
    && chmod 0644 /config/rustle-sync.json
ENV HOME=/data
ENV RUSTLE_SYNC_CONTAINER=1
LABEL io.github.zhongkechen.rustle-sync.implementation="python"
WORKDIR /data
USER 10001:10001
VOLUME ["/data"]
EXPOSE 36481/tcp 36481/udp 8888/tcp
ENTRYPOINT ["/usr/local/bin/rustle-sync"]
CMD ["serve", "--config", "/config/rustle-sync.json", "--storage", "/data", "--listen", "0.0.0.0:36481", "--http", "0.0.0.0:8888"]
