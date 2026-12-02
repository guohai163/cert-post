package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/mail"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"certpanel/internal/admin"
	"certpanel/internal/api"
	"certpanel/internal/issuer"
	"certpanel/internal/store"
)

func setting(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
func secret(key, path string) (string, error) {
	file, err := os.ReadFile(setting(key, path))
	if err != nil {
		return "", fmt.Errorf("read %s: %w", key, err)
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(file), "\n"), "\r"), nil
}

func router(s *store.Store, management http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if s.DB.PingContext(r.Context()) != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.Handle("/api/", api.New(s))
	mux.Handle("/", management)
	return mux
}

func run(ctx context.Context) error {
	key, err := secret("ADMIN_KEY_FILE", "/run/secrets/admin_key")
	if err != nil {
		return err
	}
	encoded, err := secret("MASTER_KEY_FILE", "/run/secrets/master_key")
	if err != nil {
		return err
	}
	master, err := hex.DecodeString(encoded)
	if err != nil || len(master) != 32 {
		return errors.New("MASTER_KEY_FILE 必须包含 64 位十六进制字符")
	}
	if strings.EqualFold(encoded, key) {
		return errors.New("部署主密钥与管理登录密钥必须独立")
	}
	email := os.Getenv("ACME_EMAIL")
	if address, err := mail.ParseAddress(email); err != nil || address.Address != email {
		return errors.New("请设置有效的 ACME_EMAIL")
	}
	dataDir := setting("DATA_DIR", "/data")
	if err = os.MkdirAll(dataDir, 0700); err != nil {
		return err
	}
	// A worker recovers running jobs at startup. Only one process may own a data directory.
	lock, err := os.OpenFile(filepath.Join(dataDir, "server.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("数据目录已被其他服务进程占用，或文件系统不支持加锁")
	}
	s, err := store.New(filepath.Join(dataDir, "certificates.db"), master)
	if err != nil {
		return err
	}
	defer s.DB.Close()
	ui, err := admin.New(s, key)
	if err != nil {
		return err
	}
	worker, err := issuer.New(s, email, setting("ACME_DIRECTORY", "https://acme-v02.api.letsencrypt.org/directory"))
	if err != nil {
		return err
	}

	listener, err := net.Listen("tcp", setting("LISTEN_ADDR", "127.0.0.1:8080"))
	if err != nil {
		return err
	}
	server := http.Server{Handler: router(s, ui), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	workerCtx, stopWorker := context.WithCancel(ctx)
	defer stopWorker()
	done := make(chan struct{})
	workerErr := make(chan error, 1)
	go func() { defer close(done); workerErr <- worker.Run(workerCtx) }()
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.Serve(listener) }()
	log.Printf("证书管理服务监听 %s", listener.Addr())
	select {
	case <-ctx.Done():
	case err = <-serveErr:
	case err = <-workerErr:
	}
	stopWorker()
	shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if shutErr := server.Shutdown(shutdown); shutErr != nil {
		server.Close()
	}
	<-done
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		log.Fatal(err)
	}
}
