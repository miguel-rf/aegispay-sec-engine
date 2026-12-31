# syntax=docker/dockerfile:1.7

FROM golang:1.27-bookworm AS builder

WORKDIR /src

COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

ARG VERSION=0.1.2-dev
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w -X main.Version=${VERSION}" -o /out/sec-engine ./cmd/sec-engine

FROM gcr.io/distroless/static-debian13:nonroot

WORKDIR /
COPY --from=builder /out/sec-engine /sec-engine

USER nonroot:nonroot
ENTRYPOINT ["/sec-engine"]
