FROM rust:1.98-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
# Alpine's target is musl, which links statically by default.
RUN cargo build --release --locked

FROM scratch
COPY --from=build /src/target/release/dockward /dockward
EXPOSE 2375
ENTRYPOINT ["/dockward"]
