# syntax=docker/dockerfile:1
FROM rust:1.93-alpine@sha256:4fec02de605563c297c78a31064c8335bc004fa2b0bf406b1b99441da64e2d2d AS build
RUN apk add --no-cache musl-dev gcc cmake protobuf
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN --mount=type=cache,id=keyloom-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=keyloom-target,target=/build/target,sharing=locked \
    cargo clean --package pqc-service && \
    cargo build --locked --jobs 2 --release --bin pqc-service --bin pqc-audit-receiver && \
    cp target/release/pqc-service /build/pqc-service && \
    cp target/release/pqc-audit-receiver /build/pqc-audit-receiver

# Optional Linux regression target; never copied into the production image.
FROM build AS test
RUN rustup component add clippy rustfmt
COPY tests ./tests
COPY examples ./examples
COPY config ./config
COPY sdk/fixtures/errors-v1.json ./sdk/fixtures/errors-v1.json
COPY docs/openapi.json ./docs/openapi.json
RUN --mount=type=cache,id=keyloom-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=keyloom-target,target=/build/target,sharing=locked \
    cargo clean --package pqc-service && cargo test --locked --jobs 2 --all-features -- --test-threads=1 && \
    cargo clippy --locked --jobs 2 --all-targets --all-features -- -D warnings

FROM scratch AS audit-receiver
LABEL org.opencontainers.image.licenses="Elastic-2.0"
COPY LICENSE /LICENSE
COPY --from=build /build/pqc-audit-receiver /pqc-audit-receiver
USER 65532:65532
ENTRYPOINT ["/pqc-audit-receiver"]
CMD ["/config/audit-receiver.json"]

FROM scratch AS service
LABEL org.opencontainers.image.licenses="Elastic-2.0"
COPY LICENSE /LICENSE
COPY --from=build /build/pqc-service /pqc-service
USER 65532:65532
ENTRYPOINT ["/pqc-service"]
CMD ["/config/service.json"]
