FROM rust:1.100.1-alpine@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
RUN expected=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml) && \
    test -n "$expected" && \
    test "$(rustc --version | cut -d ' ' -f 2)" = "$expected"
COPY crates ./crates
COPY apps ./apps
RUN RUSTFLAGS="-C link-self-contained=no -C target-feature=+crt-static" cargo build --locked --release -p authika-server

COPY tools/runtime-root.sh /runtime-root.sh
RUN sh /runtime-root.sh

FROM scratch
COPY packaging/licenses/ /usr/share/licenses/runtime/
COPY --from=build /runtime/ /
COPY --chmod=0555 --from=build /src/target/release/authika-server /usr/local/bin/authika-server
USER 65532:65532
ENV AUTHIKA_BIND=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/authika-server"]
