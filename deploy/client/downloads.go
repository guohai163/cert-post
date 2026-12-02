package clientdeploy

import (
	"bytes"
	"embed"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

//go:embed install.sh config.example.yaml cert-client.service cert-client.timer cert-client-heartbeat.service cert-client-heartbeat.timer
var files embed.FS

// Downloads exposes only the public installer, examples, and client binaries.
func Downloads(binaryDir string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/downloads/")
		switch name {
		case "install.sh", "config.example.yaml", "cert-client.service", "cert-client.timer",
			"cert-client-heartbeat.service", "cert-client-heartbeat.timer",
			"cert-client-linux-amd64", "cert-client-linux-arm64":
		default:
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}

		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-cache")
		if strings.HasPrefix(name, "cert-client-linux-") {
			f, err := os.Open(filepath.Join(binaryDir, name))
			if err != nil {
				http.NotFound(w, r)
				return
			}
			defer f.Close()
			info, err := f.Stat()
			if err != nil || !info.Mode().IsRegular() {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			http.ServeContent(w, r, name, info.ModTime(), f)
			return
		}
		data, _ := files.ReadFile(name)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
	})
}
