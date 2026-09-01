# ── Stage 1: Build the React frontend ────────────────────────────────────────
FROM node:22-alpine AS frontend-builder

WORKDIR /frontend
COPY frontend/package*.json ./
RUN npm ci --silent
COPY frontend/ ./
RUN npm run build

# ── Stage 2: Build the Go backend ─────────────────────────────────────────────
FROM golang:1.25.5-alpine AS backend-builder

WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o server ./cmd/server

# ── Stage 3: Minimal runtime image ────────────────────────────────────────────
FROM alpine:3.21

RUN adduser -D -g '' appuser

# Go binary
COPY --from=backend-builder /build/server /server

# Compiled frontend (served as static files by the Go HTTP server)
COPY --from=frontend-builder /frontend/dist /app/frontend/dist

USER appuser

EXPOSE 8080

ENV HTTP_ADDR=":8080" \
    STATIC_DIR="/app/frontend/dist"

ENTRYPOINT ["/server"]
