FROM rust:1-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY ebpf/endpoint-ebpf-common ./ebpf/endpoint-ebpf-common
COPY migrations ./migrations
RUN cargo build --release --bin endpoint-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/endpoint-server /usr/local/bin/endpoint-server
COPY migrations /migrations
ENV BIND_ADDR=0.0.0.0:8080
EXPOSE 8080
CMD ["endpoint-server"]
