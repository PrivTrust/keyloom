# syntax=docker/dockerfile:1
# Disposable runtime validation image with public test fixtures.
FROM rust:1.93-alpine@sha256:4fec02de605563c297c78a31064c8335bc004fa2b0bf406b1b99441da64e2d2d AS build
ARG CARGO_PROFILE=dev
ARG RUNTIME_TEST_TARGET=learner_provision_cli
ARG RUNTIME_LIBRARY_TESTS=1
RUN apk add --no-cache musl-dev gcc cmake protobuf python3
WORKDIR /build
COPY Cargo.toml Cargo.lock LICENSE ./
COPY src ./src
COPY tests ./tests
COPY examples ./examples
COPY config ./config
COPY sdk/fixtures/errors-v1.json ./sdk/fixtures/errors-v1.json
COPY docs/openapi.json ./docs/openapi.json
RUN --mount=type=cache,id=keyloom-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=keyloom-target,target=/build/target,sharing=locked \
    cargo clean --package pqc-service && \
    test "$CARGO_PROFILE" = dev -o "$CARGO_PROFILE" = release && \
    case "$RUNTIME_TEST_TARGET" in learner_provision_cli|installation_inventory) ;; *) exit 1 ;; esac && \
    test "$RUNTIME_LIBRARY_TESTS" = 0 -o "$RUNTIME_LIBRARY_TESTS" = 1 && \
    set -- --bin pqc-control --test "$RUNTIME_TEST_TARGET" && \
    if test "$RUNTIME_LIBRARY_TESTS" = 1; then set -- --lib "$@"; fi && \
    cargo test --locked --jobs 2 --profile "$CARGO_PROFILE" --all-features "$@" --no-run --message-format=json > /tmp/artifacts.jsonl && \
    mkdir -p /out/bin && \
    python3 -c 'import json,os,shutil; rows=[json.loads(x) for x in open("/tmp/artifacts.jsonl")]; artifacts=[r for r in rows if r.get("reason")=="compiler-artifact" and r.get("executable")]; names={"pqc_service":"library","pqc-control":"control-unit","learner_provision_cli":"process-test","installation_inventory":"installation-test"}; [(shutil.copy2(r["executable"], "/out/"+names[r["target"]["name"]])) for r in artifacts if r["profile"]["test"]]; output="release" if os.environ["CARGO_PROFILE"]=="release" else "debug"; [shutil.copy2("target/"+output+"/"+n,"/out/bin/"+n) for n in ["pqc-service","pqc-control","pqc-audit-receiver"]]'

FROM alpine:3.23
RUN addgroup -g 65532 service && adduser -D -H -u 65532 -G service service
COPY --from=build /out/ /check/
COPY --from=build /out/bin/ /build/target/debug/
RUN ln -s debug /build/target/release
COPY tests/fixtures /build/tests/fixtures
RUN find /build/tests/fixtures -type f -exec chmod 0444 {} +
ENV KEYLOOM_REQUIRE_HARDENING=1
USER 65532:65532
CMD ["/check/process-test", "learner_cli_attaches_configured_audit", "--nocapture"]
