# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder
WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin devhub \
    && mkdir -p /app /data \
    && chown -R devhub:devhub /app /data

WORKDIR /app

COPY --from=builder /build/target/release/devhub /app/devhub
COPY index.html client_credentials.js favicon.svg favicon.ico /app/
COPY docker/config.docker.json /app/config.docker.json
COPY docker/entrypoint.sh /app/entrypoint.sh

RUN chmod +x /app/devhub /app/entrypoint.sh \
    && chown -R devhub:devhub /app /data

USER devhub

ENV TZ=Asia/Shanghai \
    DEVHUB_CONFIG=/data/config.json \
    DEVHUB_DB_PATH=/data/project.db \
    DEVHUB_STATIC_ROOT=/app

EXPOSE 8443 8000
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD curl -kfsS https://127.0.0.1:8443/api/auth/public-key >/dev/null || exit 1

ENTRYPOINT ["/app/entrypoint.sh"]
