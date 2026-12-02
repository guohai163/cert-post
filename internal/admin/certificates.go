package admin

import (
	"archive/zip"
	"bytes"
	"database/sql"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strconv"

	"certpanel/internal/store"
)

type downloadView struct {
	Page   view
	Domain domain
}

func queueRevocation(tx *sql.Tx, id int64, f url.Values, event *store.AuditEvent) error {
	var active, running, pending bool
	err := tx.QueryRow(`SELECT d.name,d.version,d.bundle IS NOT NULL AND d.not_after>unixepoch(),
		EXISTS(SELECT 1 FROM jobs WHERE domain_id=d.id AND state='running'),
		EXISTS(SELECT 1 FROM certificate_revocations WHERE domain_id=d.id AND version=d.version)
		FROM domains d WHERE d.id=?`, id).Scan(&event.Target, &event.Version, &active, &running, &pending)
	if err != nil {
		return err
	}
	if !active || event.Version != f.Get("version") || pending {
		return formError("证书不可吊销或版本已变更，请刷新页面。")
	}
	if running {
		return formError("该域名正在签发，请等待任务完成。")
	}
	if _, err = tx.Exec(`INSERT INTO certificate_revocations(domain_id,version,requested_at,retry_at)
		VALUES(?,?,unixepoch(),unixepoch())`, id, event.Version); err != nil {
		return err
	}
	if _, err = tx.Exec("UPDATE domains SET auto=0 WHERE id=?", id); err != nil {
		return err
	}
	_, err = tx.Exec("DELETE FROM jobs WHERE domain_id=?", id)
	return err
}

func (s *server) downloadZIP(w http.ResponseWriter, r *http.Request, csrf string) {
	event := s.adminEvent(r, "domains.download")
	defer func() {
		if event.Result != "success" {
			s.note(r, event)
		}
	}()
	id, err := idParam(r.PostForm, "id")
	if err != nil {
		s.report(w, r, "domains", csrf, err)
		return
	}
	event.Target = strconv.FormatInt(id, 10)
	ctx := r.Context()
	tx, err := s.store.DB.BeginTx(ctx, nil)
	if err != nil {
		s.report(w, r, "domains", csrf, err)
		return
	}
	defer tx.Rollback()
	var sealed []byte
	err = tx.QueryRowContext(ctx, `SELECT d.name,d.version,d.bundle FROM domains d WHERE id=?
		AND d.bundle IS NOT NULL AND d.not_after>unixepoch() AND NOT EXISTS(
		SELECT 1 FROM certificate_revocations WHERE domain_id=d.id AND version=d.version)`, id).
		Scan(&event.Target, &event.Version, &sealed)
	if errors.Is(err, sql.ErrNoRows) || err == nil && event.Version != r.PostForm.Get("version") {
		err = formError("证书不可下载或版本已变更，请刷新页面。")
	}
	if err != nil {
		s.report(w, r, "domains", csrf, err)
		return
	}
	bundle, _, err := s.store.PublishedBundle(sealed, id, event.Target, event.Version)
	if err != nil {
		s.report(w, r, "domains", csrf, err)
		return
	}
	data, err := certificateZIP(bundle)
	if err == nil {
		success := event
		success.Result = "success"
		err = store.RecordAudit(ctx, tx, success)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		s.report(w, r, "domains", csrf, err)
		return
	}
	event.Result = "success"
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": bundle.Domain + ".zip"}))
	_, _ = w.Write(data)
}

func certificateZIP(b store.Bundle) ([]byte, error) {
	var buf bytes.Buffer
	archive := zip.NewWriter(&buf)
	for _, file := range []struct{ name, data string }{
		{"cert.pem", b.Cert}, {"chain.pem", b.Chain}, {"fullchain.pem", b.Fullchain}, {"privkey.pem", b.Privkey},
	} {
		header := &zip.FileHeader{Name: file.name, Method: zip.Deflate}
		header.SetMode(0600)
		dst, err := archive.CreateHeader(header)
		if err != nil {
			return nil, err
		}
		if _, err := dst.Write([]byte(file.data)); err != nil {
			return nil, err
		}
	}
	if err := archive.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
