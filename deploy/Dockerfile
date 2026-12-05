# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder

WORKDIR /src/server
COPY server/go.mod server/go.sum ./
RUN go mod download

COPY server/ ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/kvp-server ./cmd/server

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S kvp && adduser -S -G kvp kvp \
    && mkdir -p /data && chown -R kvp:kvp /data

COPY --from=builder /out/kvp-server /usr/local/bin/kvp-server

USER kvp
WORKDIR /data
VOLUME ["/data"]

EXPOSE 42069/udp

ENTRYPOINT ["/usr/local/bin/kvp-server"]
CMD ["-listen", ":42069", "-db", "/data/kvp_server.db", "-key", "/data/kvp_server.key.json", "-auth-mode", "invite_only"]
