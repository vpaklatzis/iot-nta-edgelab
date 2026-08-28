FROM golang:1.25.5-alpine AS builder

WORKDIR /build
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o simulator ./cmd/simulator

# ── runtime ──────────────────────────────────────────────────────────────────
FROM alpine:3.21

RUN adduser -D -g '' appuser && mkdir -p /data && chown appuser /data
WORKDIR /data

COPY --from=builder /build/simulator /simulator

USER appuser

# Default: sensor-only mode targeting a gateway service.
# Override via docker compose `command:`.
ENTRYPOINT ["/simulator"]
CMD ["-mode", "sensors", "-server-ip", "gateway", "-server-port", "5683", \
     "-sensors", "4", "-interval", "2s", "-log", "/data/traffic.csv"]
