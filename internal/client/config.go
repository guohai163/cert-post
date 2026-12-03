package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"certpanel/internal/protocol"
	"gopkg.in/yaml.v3"
)

type config struct {
	ServerURL     string                `json:"server_url" yaml:"server_url"`
	TokenFile     string                `json:"token_file" yaml:"token_file"`
	OutputDir     string                `json:"output_dir" yaml:"output_dir"`
	ReloadCommand []string              `json:"reload_command" yaml:"reload_command"`
	PostSync      string                `json:"post_sync" yaml:"post_sync"`
	Deployments   map[string]deployment `json:"deployments" yaml:"deployments"`
}

type deployment struct {
	Cert      string `json:"cert" yaml:"cert"`
	Chain     string `json:"chain" yaml:"chain"`
	Fullchain string `json:"fullchain" yaml:"fullchain"`
	Privkey   string `json:"privkey" yaml:"privkey"`
}

func (d deployment) files() []struct{ name, path string } {
	return []struct{ name, path string }{
		{"cert.pem", d.Cert}, {"chain.pem", d.Chain},
		{"fullchain.pem", d.Fullchain}, {"privkey.pem", d.Privkey},
	}
}

func (c config) hook() []string {
	if strings.TrimSpace(c.PostSync) != "" {
		return []string{"/bin/sh", "-ec", c.PostSync}
	}
	return c.ReloadCommand
}

func readConfig(path string) (config, error) {
	var cfg config
	file, err := os.Open(path)
	if err != nil {
		return cfg, err
	}
	defer file.Close()

	var decoder interface{ Decode(any) error }
	if strings.EqualFold(filepath.Ext(path), ".json") {
		jsonDecoder := json.NewDecoder(file)
		jsonDecoder.DisallowUnknownFields()
		decoder = jsonDecoder
	} else {
		yamlDecoder := yaml.NewDecoder(file)
		yamlDecoder.KnownFields(true)
		decoder = yamlDecoder
	}
	if err := decoder.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("failed to read client configuration: %w", err)
	}
	if decoder.Decode(new(any)) != io.EOF {
		return cfg, errors.New("configuration file must contain exactly one document")
	}
	u, err := url.Parse(cfg.ServerURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return cfg, errors.New("server_url must be an HTTPS URL")
	}
	cfg.ServerURL = strings.TrimRight(cfg.ServerURL, "/")
	if !filepath.IsAbs(cfg.OutputDir) || !filepath.IsAbs(cfg.TokenFile) {
		return cfg, errors.New("output_dir and token_file must be absolute paths")
	}
	cfg.OutputDir = filepath.Clean(cfg.OutputDir)
	if len(cfg.ReloadCommand) > 0 && !filepath.IsAbs(cfg.ReloadCommand[0]) {
		return cfg, errors.New("the first element of reload_command must be an absolute path to an executable")
	}
	if len(cfg.ReloadCommand) > 0 && strings.TrimSpace(cfg.PostSync) != "" {
		return cfg, errors.New("configure only one of post_sync and reload_command")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return cfg, err
	}
	paths := map[string]bool{absPath: true, filepath.Clean(cfg.TokenFile): true}
	for domain, deploy := range cfg.Deployments {
		canonical, err := protocol.NormalizeDomain(domain)
		if err != nil || canonical != domain {
			return cfg, fmt.Errorf("deployments must use the certificate's base domain: %q", domain)
		}
		for _, file := range deploy.files() {
			if file.path == "" {
				continue
			}
			target := filepath.Clean(file.path)
			if !filepath.IsAbs(file.path) || target == "/" || paths[target] || target == cfg.OutputDir ||
				strings.HasPrefix(target, strings.TrimRight(cfg.OutputDir, "/")+"/") {
				return cfg, fmt.Errorf("invalid or conflicting certificate deployment path: %q", file.path)
			}
			paths[target] = true
		}
	}
	return cfg, nil
}
