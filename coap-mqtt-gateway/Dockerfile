FROM golang:1.25.5-alpine AS builder

WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o gateway ./cmd/gateway

# ── runtime ──────────────────────────────────────────────────────────────────
FROM alpine:3.21

RUN adduser -D -g '' appuser

COPY --from=builder /build/gateway /gateway

USER appuser

# Binds to 0.0.0.0 so Docker can forward the UDP port.
# Override via docker compose `command:`.
ENTRYPOINT ["/gateway"]
CMD ["-listen-ip", "0.0.0.0", "-listen-port", "5683", \
     "-mqtt-broker", "tcp://mosquitto:1883", "-verbose"]
