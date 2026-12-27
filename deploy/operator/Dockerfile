FROM rust:1.100.1-alpine@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --locked --release && cp target/release/authika-operator /operator

FROM scratch
COPY --chmod=0555 --from=build /operator /usr/local/bin/authika-operator
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/authika-operator"]
