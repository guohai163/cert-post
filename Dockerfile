FROM golang:1.26-alpine AS build
WORKDIR /src
RUN apk add --no-cache build-base
COPY go.mod go.sum ./
RUN go mod download
COPY internal/ ./internal/
COPY cmd/ ./cmd/
COPY deploy/client/ ./deploy/client/
RUN CGO_ENABLED=1 go build -trimpath -o /out/cert-server ./cmd/cert-server

FROM build AS client-build
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o /clients/cert-client-linux-amd64 ./cmd/cert-client && \
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o /clients/cert-client-linux-arm64 ./cmd/cert-client

FROM scratch AS clients
COPY --from=client-build /clients/ /

FROM alpine:3.23 AS server
RUN apk add --no-cache ca-certificates && \
    addgroup -g 10001 certpanel && adduser -D -u 10001 -G certpanel certpanel && \
    mkdir -p /data && chown certpanel:certpanel /data && chmod 0700 /data
COPY --from=build /out/cert-server /usr/local/bin/cert-server
COPY --from=client-build /clients/ /usr/local/share/cert-client/
USER 10001:10001
ENV DATA_DIR=/data LISTEN_ADDR=:8080 CLIENT_DOWNLOAD_DIR=/usr/local/share/cert-client
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/cert-server"]
