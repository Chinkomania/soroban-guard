# syntax=docker/dockerfile:1

FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime
COPY --from=build /src/target/release/soroban-guard /usr/local/bin/soroban-guard
ENTRYPOINT ["soroban-guard"]
CMD ["--help"]
