FROM rust:1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
RUN expected=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml) && \
    test -n "$expected" && \
    test "$(rustc --version | cut -d ' ' -f 2)" = "$expected"
COPY crates ./crates
COPY apps ./apps
RUN cargo build --locked --release -p authika-server

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime-files
COPY tools/runtime-root.sh /runtime-root.sh
RUN sh /runtime-root.sh

FROM scratch
COPY --from=runtime-files /runtime/ /
COPY --chmod=0555 --from=build /src/target/release/authika-server /usr/local/bin/authika-server
USER 65532:65532
ENV AUTHIKA_BIND=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/authika-server"]
