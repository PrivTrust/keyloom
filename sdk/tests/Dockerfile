FROM rust:1.93-alpine@sha256:4fec02de605563c297c78a31064c8335bc004fa2b0bf406b1b99441da64e2d2d
RUN apk add --no-cache musl-dev gcc cmake protobuf nodejs npm python3 py3-pip go openjdk21-jdk maven
RUN rustup component add clippy rustfmt
ENV GOTOOLCHAIN=auto
WORKDIR /work
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY config ./config
COPY docs/openapi.json ./docs/openapi.json
COPY tests ./tests
COPY examples ./examples
RUN cargo build --locked --features operator-cli --bins --examples
COPY sdk ./sdk
RUN python3 -m venv /venv && /venv/bin/pip install ./sdk/python
RUN npm ci --prefix sdk/typescript --ignore-scripts && npm run build --prefix sdk/typescript
RUN cargo install wasm-bindgen-cli --version 0.2.130 --locked
RUN sh sdk/rust/wasm/build.sh
RUN cargo test --manifest-path sdk/rust/Cargo.toml --locked
RUN cd sdk/go && go test ./...
RUN mvn -B -f sdk/java/pom.xml test
ENV KEYLOOM_PYTHON=/venv/bin/python
CMD ["/venv/bin/python", "sdk/tests/run_live.py"]
