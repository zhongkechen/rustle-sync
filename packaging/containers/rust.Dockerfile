FROM rust:1-bookworm AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends libssl-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src/rust
COPY rust/Cargo.toml rust/Cargo.lock ./
COPY rust/src/ ./src/
COPY resources/assets/ ./assets/
COPY resources/sql/storage-v1.sql ./src/daemon/storage_schema.sql
COPY resources/sql/storage-v1-protected.sql ./src/protected_schema.sql
COPY resources/sql/storage-v1-preflight.sql ./src/protected_preflight.sql
COPY resources/tls/ffdhe2048.pem ./src/ffdhe2048.pem
RUN cargo build --locked --release --bin rustle-sync

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/rust/target/release/rustle-sync /usr/local/bin/rustle-sync
RUN useradd --uid 10001 --user-group --home-dir /data --no-create-home --shell /usr/sbin/nologin rustle \
    && install -d -o rustle -g rustle -m 0750 /data \
    && install -d -m 0755 /config \
    && printf '{}\n' > /config/rustle-sync.json \
    && chmod 0644 /config/rustle-sync.json
ENV HOME=/data
ENV MALLOC_ARENA_MAX=2
ENV RUSTLE_SYNC_CONTAINER=1
LABEL io.github.zhongkechen.rustle-sync.implementation="rust"
WORKDIR /data
USER 10001:10001
VOLUME ["/data"]
EXPOSE 36481/tcp 36481/udp 8888/tcp
ENTRYPOINT ["/usr/local/bin/rustle-sync"]
CMD ["serve", "--config", "/config/rustle-sync.json", "--storage", "/data", "--listen", "0.0.0.0:36481", "--http", "0.0.0.0:8888"]
