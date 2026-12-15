# syntax=docker/dockerfile:1

FROM golang:1.26-bookworm AS build

WORKDIR /src

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=bind,source=go.mod,target=go.mod \
    --mount=type=bind,source=go.sum,target=go.sum \
    go mod download

COPY go.mod go.sum ./
COPY cmd ./cmd
COPY internal ./internal

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" -o /out/k8s-mcp-gateway ./cmd/gateway

FROM gcr.io/distroless/static-debian12:nonroot AS runtime

WORKDIR /app
COPY --from=build --link /out/k8s-mcp-gateway /app/k8s-mcp-gateway

LABEL org.opencontainers.image.source="https://github.com/KDim67/k8s-mcp-gateway"

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/app/k8s-mcp-gateway"]
