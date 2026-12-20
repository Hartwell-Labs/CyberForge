# ── Stage 1: Build ──
FROM rust:1.99-bookworm AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap-dev libssl-dev pkg-config && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --workspace

# ── Stage 2: Runtime ──
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap0.8 libssl3 ca-certificates && \
    rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/netrecon /usr/local/bin/
COPY --from=builder /src/target/release/packeteye /usr/local/bin/
COPY --from=builder /src/target/release/shadowscan /usr/local/bin/
COPY --from=builder /src/target/release/hashsleuth /usr/local/bin/
COPY --from=builder /src/target/release/cyberforge /usr/local/bin/
RUN chmod +x /usr/local/bin/netrecon /usr/local/bin/packeteye \
    /usr/local/bin/shadowscan /usr/local/bin/hashsleuth /usr/local/bin/cyberforge
RUN useradd -m sec
USER sec
ENTRYPOINT ["netrecon"]
