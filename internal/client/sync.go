// Package client synchronizes authorized certificate bundles to a Linux host.
package client

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"certpanel/internal/protocol"
)

func isDigest(s string) bool {
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

type api struct {
	base, token string
	client      *http.Client
}

func (a api) request(ctx context.Context, method, path string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Accept", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("certificate server request failed: %w", err)
	}
	return resp, nil
}

func (a api) get(ctx context.Context, path string, dst any) error {
	resp, err := a.request(ctx, http.MethodGet, path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// Response bodies and headers may contain credentials.
		return fmt.Errorf("certificate server returned HTTP %d", resp.StatusCode)
	}
	const limit = 8 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return fmt.Errorf("failed to read the certificate server response: %w", err)
	}
	if len(body) > limit {
		return errors.New("certificate server response is too large")
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return errors.New("invalid certificate server response format")
	}
	return nil
}

func connect(cfg config) (api, error) {
	key, err := os.ReadFile(cfg.TokenFile)
	if err != nil {
		return api{}, err
	}
	token := strings.TrimSpace(string(key))
	if !isDigest(token) {
		return api{}, errors.New("invalid client token format")
	}
	return api{base: cfg.ServerURL, token: token, client: &http.Client{
		Timeout: 45 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}, nil
}

// Heartbeat reports this client's presence without touching local certificate files.
func Heartbeat(ctx context.Context, configPath string) error {
	cfg, err := readConfig(configPath)
	if err != nil {
		return err
	}
	a, err := connect(cfg)
	if err != nil {
		return err
	}
	resp, err := a.request(ctx, http.MethodPost, "/api/v1/heartbeat")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("heartbeat request returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// Sync performs one synchronization. Each list and bundle request is authorized by
// the server independently, including when the token changes during a sync.
func Sync(ctx context.Context, configPath string) error {
	cfg, err := readConfig(configPath)
	if err != nil {
		return err
	}
	a, err := connect(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.OutputDir, 0700); err != nil {
		return err
	}
	// Lock the directory inode so manual and systemd runs cannot interleave.
	dir, err := os.Open(cfg.OutputDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("could not lock the certificate directory (another sync may be running): %w", err)
	}
	return syncCertificates(ctx, cfg, a)
}

func syncCertificates(ctx context.Context, cfg config, a api) error {
	var list struct {
		Certificates []protocol.Certificate `json:"certificates"`
	}
	if err := a.get(ctx, "/api/v1/certificates", &list); err != nil {
		return err
	}
	if list.Certificates == nil {
		return errors.New("missing certificate list")
	}

	var updates []release
	var deployments []deploymentFile
	seen := make(map[string]bool)
	for _, c := range list.Certificates {
		canonical, err := protocol.NormalizeDomain(c.Domain)
		if err != nil || canonical != c.Domain || c.ID < 1 || !isDigest(c.Version) || seen[c.Domain] {
			return errors.New("certificate list contains an invalid domain or version")
		}
		seen[c.Domain] = true
		domainDir := filepath.Join(cfg.OutputDir, c.Domain)
		current, err := os.Readlink(filepath.Join(domainDir, "current"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("failed to read the current certificate version for %s: %w", c.Domain, err)
		}
		r := release{domainDir, current}
		if current != c.Version {
			var bundle protocol.Bundle
			if err := a.get(ctx, fmt.Sprintf("/api/v1/certificates/%d/bundle", c.ID), &bundle); err != nil {
				return fmt.Errorf("%s: %w", c.Domain, err)
			}
			// The server may publish a new version between the list and this GET.
			if bundle.ID != c.ID || bundle.Domain != c.Domain || !isDigest(bundle.Version) {
				return fmt.Errorf("certificate bundle identity mismatch for %s", c.Domain)
			}
			if err := protocol.ValidateBundle(bundle, time.Now()); err != nil {
				return fmt.Errorf("certificate bundle validation failed for %s: %w", c.Domain, err)
			}
			if err := stage(domainDir, bundle); err != nil {
				return fmt.Errorf("failed to write the new certificate version for %s: %w", c.Domain, err)
			}
			r.version = bundle.Version
			updates = append(updates, r)
		}
		files, err := r.deploymentUpdates(cfg.Deployments[c.Domain])
		if err != nil {
			return fmt.Errorf("failed to check certificate deployment files for %s: %w", c.Domain, err)
		}
		deployments = append(deployments, files...)
	}

	// Record reload intent before publishing changes. A process restart or
	// unsuccessful command will retry the reload after the next complete sync.
	marker := filepath.Join(cfg.OutputDir, ".reload-pending")
	command := cfg.hook()
	if len(command) > 0 && (len(updates) > 0 || len(deployments) > 0) {
		if err := os.WriteFile(marker, []byte("pending\n"), 0600); err != nil {
			return err
		}
		if err := syncDir(cfg.OutputDir); err != nil {
			return err
		}
	}
	for _, r := range updates {
		if err := r.activate(); err != nil {
			return err
		}
	}
	for _, file := range deployments {
		if err := file.install(); err != nil {
			return fmt.Errorf("failed to deploy certificate to %s: %w", file.path, err)
		}
	}
	if len(command) == 0 {
		return nil
	}
	if _, err := os.Stat(marker); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cmdCtx, command[0], command[1:]...)
	// A shell hook can start subprocesses. Cancel the group before releasing the sync lock.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if cmdCtx.Err() != nil {
			err = cmdCtx.Err()
		}
		return fmt.Errorf("post-sync command failed and will be retried on the next sync: %w", err)
	}
	if err := os.Remove(marker); err != nil {
		return err
	}
	return syncDir(cfg.OutputDir)
}
