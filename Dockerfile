FROM rust:bookworm AS builder
WORKDIR /app

COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs && echo "pub fn placeholder() {}" > src/lib.rs
RUN cargo build --release || true

COPY src ./src
COPY web ./web
RUN touch src/main.rs src/lib.rs && cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app

COPY --from=builder /app/target/release/muse-bridge-v2 /usr/local/bin/muse-bridge-v2

ENV HOST=0.0.0.0
ENV PORT=8080
ENV DATABASE_PATH=/data/bridge_v2.db
EXPOSE 8080

CMD ["/usr/local/bin/muse-bridge-v2"]
