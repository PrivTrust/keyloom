# syntax=docker/dockerfile:1
FROM rust:1.93-alpine@sha256:4fec02de605563c297c78a31064c8335bc004fa2b0bf406b1b99441da64e2d2d AS build
RUN apk add --no-cache musl-dev gcc
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --locked --release --bin pqc-service && test -x target/release/pqc-service

# Optional Linux regression target; never copied into the production image.
FROM build AS test
COPY tests ./tests
COPY config ./config
COPY sdk/fixtures/errors-v1.json ./sdk/fixtures/errors-v1.json
COPY docs/openapi.json ./docs/openapi.json
RUN cargo test --locked --all-features

FROM scratch
LABEL org.opencontainers.image.licenses="Elastic-2.0"
COPY LICENSE /LICENSE
COPY --from=build /build/target/release/pqc-service /pqc-service
USER 65532:65532
ENTRYPOINT ["/pqc-service"]
CMD ["/config/service.json"]
