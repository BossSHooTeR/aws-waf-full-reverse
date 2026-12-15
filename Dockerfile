# Build stage: static binaries, no cgo.
FROM golang:1.22-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0

COPY go.mod go.sum ./
RUN go mod download

COPY waf waf
COPY api api
COPY cmd cmd

ARG VERSION=dev
RUN go build -trimpath \
        -ldflags "-s -w -X main.version=${VERSION}" \
        -o /out/wafapi ./cmd/wafapi \
 && go build -trimpath \
        -ldflags "-s -w -X main.version=${VERSION}" \
        -o /out/wafcli ./cmd/wafcli

# Run stage: CA roots for the TLS legs, tzdata for logs, nothing else.
FROM alpine:3.20
LABEL org.opencontainers.image.title="aws-waf-full-reverse" \
      org.opencontainers.image.description="Browser-free AWS WAF challenge solver in Go" \
      org.opencontainers.image.url="https://t.me/BossSHooTeR" \
      org.opencontainers.image.source="https://github.com/BossSHooTeR/aws-waf-full-reverse" \
      org.opencontainers.image.vendor="BossSHooTeR" \
      org.opencontainers.image.licenses="BSD-3-Clause"
RUN apk add --no-cache ca-certificates tzdata \
 && adduser -D -u 10001 app
WORKDIR /app
COPY --from=build /out/wafapi /app/wafapi
COPY --from=build /out/wafcli /app/wafcli
USER app
ENV WAF_ADDR=0.0.0.0:8090 \
    TMPDIR=/tmp
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
    CMD wget -qO- http://127.0.0.1:8090/health || exit 1
ENTRYPOINT ["/app/wafapi"]
