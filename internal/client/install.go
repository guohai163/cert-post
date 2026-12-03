package client

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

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
				return fmt.Errorf("staged certificate file does not match the downloaded version: %s", name)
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
	return replaceLink(filepath.Join(r.dir, "current"), r.version)
}

type deploymentFile struct {
	path     string
	data     []byte
	existing os.FileInfo
}

func (r release) deploymentUpdates(deploy deployment) ([]deploymentFile, error) {
	var updates []deploymentFile
	for _, file := range deploy.files() {
		if file.path == "" {
			continue
		}
		path := filepath.Clean(file.path)
		data, err := os.ReadFile(filepath.Join(r.dir, r.version, file.name))
		if err != nil {
			return nil, err
		}
		update := deploymentFile{path: path, data: data}
		info, err := os.Lstat(path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				return nil, err
			}
		case err != nil:
			return nil, err
		case info.Mode()&os.ModeSymlink != 0:
		case !info.Mode().IsRegular():
			return nil, fmt.Errorf("expected a regular file at the certificate deployment path: %s", path)
		case isPrivateDeploymentFile(info):
			update.existing = info
			matches, err := update.matches()
			if err != nil {
				return nil, err
			}
			if matches {
				continue
			}
		}
		updates = append(updates, update)
	}
	return updates, nil
}

func isPrivateDeploymentFile(info os.FileInfo) bool {
	stat := info.Sys().(*syscall.Stat_t)
	return info.Mode() == 0600 && stat.Nlink == 1 && int(stat.Uid) == os.Geteuid()
}

func (d deploymentFile) openExisting(flags int) (*os.File, error) {
	file, err := os.OpenFile(d.path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err == nil && (!os.SameFile(info, d.existing) || !isPrivateDeploymentFile(info)) {
		err = fmt.Errorf("certificate deployment file was replaced or its attributes changed: %s", d.path)
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func (d deploymentFile) matches() (bool, error) {
	if d.existing.Size() != int64(len(d.data)) {
		return false, nil
	}
	file, err := d.openExisting(os.O_RDONLY)
	if err != nil {
		return false, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(len(d.data))+1))
	return bytes.Equal(data, d.data), err
}

func (d deploymentFile) install() error {
	if d.existing != nil {
		// A single-file bind mount keeps the inode open across renewals.
		file, err := d.openExisting(os.O_WRONLY)
		if err != nil {
			return err
		}
		defer file.Close()
		// Write before truncating so the mounted file is never emptied on renewal.
		if _, err := file.Write(d.data); err != nil {
			return err
		}
		if err := file.Truncate(int64(len(d.data))); err != nil {
			return err
		}
		return file.Sync()
	}

	// Publish a private copy for new paths and files we cannot safely update in place.
	dir := filepath.Dir(d.path)
	file, err := os.CreateTemp(dir, ".deploy-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = file.Chmod(0600)
	if err == nil {
		_, err = file.Write(d.data)
	}
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(file.Name(), d.path); err != nil {
		return err
	}
	return syncDir(dir)
}

func replaceLink(path, target string) error {
	dir := filepath.Dir(path)
	tmp, err := os.MkdirTemp(dir, ".switch-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	link := filepath.Join(tmp, "link")
	if err := os.Symlink(target, link); err != nil {
		return err
	}
	if err := os.Rename(link, path); err != nil {
		return err
	}
	return syncDir(dir)
}
