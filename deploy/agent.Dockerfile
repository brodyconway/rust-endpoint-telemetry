FROM rust:1-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY ebpf ./ebpf
COPY migrations ./migrations
RUN cargo build --release --bin endpoint-agent

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/endpoint-agent /usr/local/bin/endpoint-agent
CMD ["endpoint-agent"]
