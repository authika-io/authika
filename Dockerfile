FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml ./
COPY crates ./crates
COPY apps ./apps
RUN cargo build --release -p authika-server

FROM debian:bookworm-slim
RUN groupadd --system authika && useradd --system --gid authika authika
COPY --from=build /src/target/release/authika-server /usr/local/bin/authika-server
USER authika
ENV AUTHIKA_BIND=0.0.0.0:8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/authika-server"]
