# syntax=docker/dockerfile:1
FROM rust:1.100-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS build
WORKDIR /src
ARG TARGETARCH
# The signed official extension. A sandboxed worker cannot download anything itself.
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) sum=b66f800b84197768a9cc4d65c293d824c94f37f04b3d640c970d2e79aad8f7b0 ;; \
      arm64) sum=d8bb1c0ecb28ca10c6be7d293f1518875bd1f0054beda8b5ffdde3b4436cbac3 ;; \
      *) echo "unsupported architecture: $TARGETARCH"; exit 1 ;; \
    esac; \
    mkdir -p /out/opt/aqs/extensions; \
    curl -fsSL "https://extensions.duckdb.org/v2.0.1/linux_$TARGETARCH/httpfs.duckdb_extension.gz" \
      | gunzip > /out/opt/aqs/extensions/httpfs.duckdb_extension; \
    echo "$sum  /out/opt/aqs/extensions/httpfs.duckdb_extension" | sha256sum -c -
# The socket directory belongs to the server and is shared through the group.
RUN install -d -o 10001 -g 10001 -m 0750 /out/run/aqs \
 && install -d -o 10002 -g 10001 -m 0700 /out/spill
COPY . .
ENV SQLX_OFFLINE=true
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p aqs-cli \
 && install -D target/release/aqs /out/usr/local/bin/aqs

# No shell, no package manager. Includes CA certificates and libstdc++.
FROM gcr.io/distroless/cc-debian12@sha256:e5d81ddde149641e2a9ba55be4545bc125c67de07508b03ba4c22e6eb0ded5aa
COPY --from=build /out/ /
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/aqs"]
