# syntax=docker/dockerfile:1

FROM golang:1.26 AS builder
ARG TARGETOS=linux
ARG TARGETARCH=amd64

WORKDIR /workspace
COPY go.mod go.sum* ./
RUN if [ -f go.sum ]; then go mod download; fi

COPY cmd/ cmd/
COPY internal/ internal/

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /egress-proxy-injector ./cmd/injector

FROM gcr.io/distroless/static:nonroot
WORKDIR /
COPY --from=builder /egress-proxy-injector /egress-proxy-injector
USER 65532:65532

ENTRYPOINT ["/egress-proxy-injector"]
