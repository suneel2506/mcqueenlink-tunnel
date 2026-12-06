# syntax=docker/dockerfile:1

FROM golang:1.22-bookworm AS builder

ARG VERSION=1.0.0
ARG GIT_COMMIT=release-1.0.0
ARG BUILD_TIME=2026-12-05T00:00:00Z

WORKDIR /src

COPY go.mod go.sum* ./
RUN go mod download

COPY . .

RUN LDFLAGS="-s -w \
      -X github.com/mcqueenlink/tunnel/backend/internal/version.Version=${VERSION} \
      -X github.com/mcqueenlink/tunnel/backend/internal/version.GitCommit=${GIT_COMMIT} \
      -X github.com/mcqueenlink/tunnel/backend/internal/version.BuildTime=${BUILD_TIME}" \
    && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="${LDFLAGS}" -o /out/mcqueenlink-server ./cmd/server \
    && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="${LDFLAGS}" -o /out/mcqueenlink-relay ./cmd/relay \
    && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="${LDFLAGS}" -o /out/mcqueenlink-agent ./cmd/connector

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl postgresql-client \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin mcqueenlink

WORKDIR /app

COPY --from=builder /out/mcqueenlink-server /usr/local/bin/mcqueenlink-server
COPY --from=builder /out/mcqueenlink-relay /usr/local/bin/mcqueenlink-relay
COPY --from=builder /out/mcqueenlink-agent /usr/local/bin/mcqueenlink-agent
COPY --from=builder /src/migrations /app/migrations
COPY --from=builder /src/api/openapi.yaml /app/api/openapi.yaml

USER mcqueenlink

EXPOSE 8080 8088 8443 9443

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/api/v1/health || exit 1

ENTRYPOINT ["/usr/local/bin/mcqueenlink-server"]
