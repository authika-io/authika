FROM rust:1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
RUN expected=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml) && \
    test -n "$expected" && \
    test "$(rustc --version | cut -d ' ' -f 2)" = "$expected"
COPY crates ./crates
COPY apps ./apps
RUN cargo build --locked --release -p authika-server

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN groupadd --system authika && useradd --system --gid authika authika
COPY --from=build /src/target/release/authika-server /usr/local/bin/authika-server
USER authika
ENV AUTHIKA_BIND=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/authika-server"]
