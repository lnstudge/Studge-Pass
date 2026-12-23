# Stage 1: compile the relay. Stage 2: copy only the binary, run as nobody.
FROM rust:1.100-bookworm AS builder
WORKDIR /build
# Use the image's own toolchain; rust-toolchain.toml would download another.
ENV RUSTUP_TOOLCHAIN=1.100
COPY . .
RUN cargo build --release -p studge-relay --locked

FROM debian:bookworm-slim AS runtime
RUN mkdir /data && chown nobody:nogroup /data
COPY --from=builder /build/target/release/studge-relay /usr/local/bin/studge-relay
ENV STUDGE_RELAY_LISTEN=0.0.0.0:8787 \
    STUDGE_RELAY_DATABASE_PATH=/data/relay.db \
    STUDGE_RELAY_SERVER_SETUP_PATH=/data/setup.bin \
    STUDGE_RELAY_KT_LOG_KEY_PATH=/run/studge/kt-log-key.bin
USER nobody
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/studge-relay"]
