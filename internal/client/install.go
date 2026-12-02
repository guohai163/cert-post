package client

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"certpanel/internal/protocol"
)

type release struct {
	dir, version string
}

func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// Stage in the destination filesystem. Only a complete, flushed release ever
// gets the final version name (and thus can become a current link target).
func stage(domainDir string, b protocol.Bundle) error {
	if err := os.MkdirAll(domainDir, 0700); err != nil {
		return err
	}
	if err := syncDir(filepath.Dir(domainDir)); err != nil {
		return err
	}
	files := map[string]string{
		"cert.pem": b.Cert, "chain.pem": b.Chain, "fullchain.pem": b.Fullchain, "privkey.pem": b.Privkey,
	}
	dest := filepath.Join(domainDir, b.Version)
	if _, err := os.Lstat(dest); err == nil {
		// A previous run may have staged this version before another download failed.
		for name, expected := range files {
			data, err := os.ReadFile(filepath.Join(dest, name))
			if err != nil || string(data) != expected {
				return fmt.Errorf("本机已暂存的版本文件不一致: %s", name)
			}
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp, err := os.MkdirTemp(domainDir, ".incoming-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for name, data := range files {
		f, err := os.OpenFile(filepath.Join(tmp, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, err = f.WriteString(data)
		if err == nil {
			err = f.Sync()
		}
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
	}
	if err := syncDir(tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return err
	}
	return syncDir(domainDir)
}

func (r release) activate() error {
	tmp, err := os.MkdirTemp(r.dir, ".switch-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	link := filepath.Join(tmp, "link")
	if err := os.Symlink(r.version, link); err != nil {
		return err
	}
	if err := os.Rename(link, filepath.Join(r.dir, "current")); err != nil {
		return err
	}
	return syncDir(r.dir)
}
