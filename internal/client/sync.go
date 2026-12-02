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
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"certpanel/internal/protocol"
)

type config struct {
	ServerURL     string   `json:"server_url"`
	TokenFile     string   `json:"token_file"`
	OutputDir     string   `json:"output_dir"`
	ReloadCommand []string `json:"reload_command"`
}

func readConfig(path string) (config, error) {
	var cfg config
	file, err := os.Open(path)
	if err != nil {
		return cfg, err
	}
	defer file.Close()
	dec := json.NewDecoder(file)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("读取客户端配置失败: %w", err)
	}
	if dec.Decode(new(any)) != io.EOF {
		return cfg, errors.New("配置文件必须为单个 JSON 对象")
	}
	u, err := url.Parse(cfg.ServerURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return cfg, errors.New("server_url 必须是 HTTPS 地址")
	}
	cfg.ServerURL = strings.TrimRight(cfg.ServerURL, "/")
	if !filepath.IsAbs(cfg.OutputDir) || !filepath.IsAbs(cfg.TokenFile) {
		return cfg, errors.New("output_dir 和 token_file 必须为绝对路径")
	}
	if len(cfg.ReloadCommand) > 0 && !filepath.IsAbs(cfg.ReloadCommand[0]) {
		return cfg, errors.New("reload_command 第一项必须为可执行文件的绝对路径")
	}
	return cfg, nil
}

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

func (a api) get(ctx context.Context, path string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Accept", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("访问证书服务失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// Response bodies and headers may contain credentials.
		return fmt.Errorf("证书服务返回 HTTP %d", resp.StatusCode)
	}
	const limit = 8 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return fmt.Errorf("读取证书服务响应失败: %w", err)
	}
	if len(body) > limit {
		return errors.New("证书服务响应过大")
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return errors.New("证书服务响应格式无效")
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
	key, err := os.ReadFile(cfg.TokenFile)
	if err != nil {
		return err
	}
	token := strings.TrimSpace(string(key))
	if !isDigest(token) {
		return errors.New("客户机密钥格式无效")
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
		return fmt.Errorf("无法独占证书目录，可能已有同步任务: %w", err)
	}
	a := api{base: cfg.ServerURL, token: token, client: &http.Client{
		Timeout: 45 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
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
		return errors.New("缺少证书清单")
	}

	var updates []release
	seen := make(map[string]bool)
	for _, c := range list.Certificates {
		canonical, err := protocol.NormalizeDomain(c.Domain)
		if err != nil || canonical != c.Domain || c.ID < 1 || !isDigest(c.Version) || seen[c.Domain] {
			return errors.New("证书清单包含无效的域名或版本")
		}
		seen[c.Domain] = true
		domainDir := filepath.Join(cfg.OutputDir, c.Domain)
		current, err := os.Readlink(filepath.Join(domainDir, "current"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("读取 %s 当前版本失败: %w", c.Domain, err)
		}
		if current == c.Version {
			continue
		}
		var bundle protocol.Bundle
		if err := a.get(ctx, fmt.Sprintf("/api/v1/certificates/%d/bundle", c.ID), &bundle); err != nil {
			return fmt.Errorf("%s: %w", c.Domain, err)
		}
		// The server may publish a new version between the list and this GET.
		if bundle.ID != c.ID || bundle.Domain != c.Domain || !isDigest(bundle.Version) {
			return fmt.Errorf("%s 的证书包标识不匹配", c.Domain)
		}
		if err := protocol.ValidateBundle(bundle, time.Now()); err != nil {
			return fmt.Errorf("%s 的证书包校验失败: %w", c.Domain, err)
		}
		if err := stage(domainDir, bundle); err != nil {
			return fmt.Errorf("%s 写入新版本失败: %w", c.Domain, err)
		}
		updates = append(updates, release{domainDir, bundle.Version})
	}

	// Record reload intent before any link is switched. A process restart or
	// unsuccessful command will retry the reload after the next complete sync.
	marker := filepath.Join(cfg.OutputDir, ".reload-pending")
	if len(cfg.ReloadCommand) > 0 && len(updates) > 0 {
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
	if len(cfg.ReloadCommand) == 0 {
		return nil
	}
	if _, err := os.Stat(marker); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	cmdCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if err := exec.CommandContext(cmdCtx, cfg.ReloadCommand[0], cfg.ReloadCommand[1:]...).Run(); err != nil {
		return fmt.Errorf("重载失败，下次同步将重试: %w", err)
	}
	if err := os.Remove(marker); err != nil {
		return err
	}
	return syncDir(cfg.OutputDir)
}
