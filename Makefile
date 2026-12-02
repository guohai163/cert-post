.PHONY: test clients server

test:
	go test ./...

clients:
	mkdir -p build
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o build/cert-client-linux-amd64 ./cmd/cert-client
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o build/cert-client-linux-arm64 ./cmd/cert-client

server:
	mkdir -p build
	CGO_ENABLED=1 go build -trimpath -o build/cert-server ./cmd/cert-server
