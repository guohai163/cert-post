// Package api serves authenticated certificate and heartbeat requests.
package api

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"certpanel/internal/requestip"
	"certpanel/internal/store"
)

type handler struct {
	s       *store.Store
	proxies requestip.Proxies
}

func New(s *store.Store) http.Handler {
	proxies, _ := requestip.Configured()
	h := handler{s, proxies}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/certificates", h.list)
	mux.HandleFunc("GET /api/v1/certificates/{id}/bundle", h.bundle)
	mux.HandleFunc("POST /api/v1/heartbeat", h.heartbeat)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "application/json")
		mux.ServeHTTP(w, r)
	})
}

func fail(w http.ResponseWriter, code int) {
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": http.StatusText(code)})
}

type clientRequest struct {
	id     int64
	name   string
	ip     string
	digest []byte
}

func (h handler) authorize(w http.ResponseWriter, r *http.Request, db interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, digest []byte) (clientRequest, bool) {
	if digest == nil {
		rejectToken(w)
		return clientRequest{}, false
	}
	client := clientRequest{ip: h.proxies.IP(r), digest: digest}
	err := db.QueryRowContext(r.Context(), `UPDATE clients SET last_request_ip=?
		WHERE token_hash=? AND revoked=0 AND expires_at>unixepoch() RETURNING id,name`, client.ip, digest).Scan(&client.id, &client.name)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		rejectToken(w)
	case err != nil:
		fail(w, 500)
	default:
		return client, true
	}
	return clientRequest{}, false
}

func rejectToken(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="certificates"`)
	fail(w, 401)
}

func (h handler) heartbeat(w http.ResponseWriter, r *http.Request) {
	digest := keyDigest(r)
	if digest == nil {
		rejectToken(w)
		return
	}
	ctx := r.Context()
	tx, err := h.s.DB.BeginTx(ctx, nil)
	if err != nil {
		fail(w, 500)
		return
	}
	defer tx.Rollback()
	client, ok := h.authorize(w, r, tx, digest)
	if !ok {
		return
	}
	at := time.Now().Unix()
	_, err = tx.ExecContext(ctx, `UPDATE client_heartbeats SET last_seen_at=MAX(last_seen_at,?) WHERE client_id=?`, at, client.id)
	if err == nil {
		_, err = tx.ExecContext(ctx, "INSERT INTO client_heartbeat_events(client_id,at,ip) VALUES(?,?,?)", client.id, at, client.ip)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		fail(w, 500)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Recheck client state together with grants and the active version in a single snapshot.
const available = ` FROM domains d JOIN grants g ON g.domain_id=d.id JOIN clients c ON c.id=g.client_id
 WHERE c.id=? AND c.token_hash=? AND c.revoked=0 AND c.expires_at>unixepoch()
 AND d.bundle IS NOT NULL AND d.not_after>unixepoch()
 AND NOT EXISTS(SELECT 1 FROM certificate_revocations r WHERE r.domain_id=d.id AND r.version=d.version)`

func keyDigest(r *http.Request) []byte {
	kind, key, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(kind, "Bearer") || len(key) != 64 {
		return nil
	}
	if _, err := hex.DecodeString(key); err != nil {
		return nil
	}
	return store.TokenHash(key)
}

func (h handler) list(w http.ResponseWriter, r *http.Request) {
	client, ok := h.authorize(w, r, h.s.DB, keyDigest(r))
	if !ok {
		return
	}
	rows, err := h.s.DB.QueryContext(r.Context(), "SELECT d.id,d.name,d.version,d.not_after"+available+" ORDER BY d.name", client.id, client.digest)
	if err != nil {
		fail(w, 500)
		return
	}
	defer rows.Close()
	items := []store.Certificate{}
	for rows.Next() {
		var c store.Certificate
		var exp int64
		if err = rows.Scan(&c.ID, &c.Domain, &c.Version, &exp); err != nil {
			fail(w, 500)
			return
		}
		c.ExpiresAt = time.Unix(exp, 0).UTC()
		items = append(items, c)
	}
	if rows.Err() != nil {
		fail(w, 500)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string][]store.Certificate{"certificates": items})
}

func (h handler) bundle(w http.ResponseWriter, r *http.Request) {
	client, ok := h.authorize(w, r, h.s.DB, keyDigest(r))
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		fail(w, 404)
		return
	}
	ctx := r.Context()
	event := store.AuditEvent{ClientID: client.id, Source: "client", Actor: client.name, Action: "certificates.download", Target: strconv.FormatInt(id, 10), IP: client.ip, Result: "failed"}
	tx, err := h.s.DB.BeginTx(ctx, nil)
	if err != nil {
		fail(w, 500)
		return
	}
	defer tx.Rollback()
	var encrypted []byte
	err = tx.QueryRowContext(ctx, "SELECT d.bundle,d.name,d.version"+available+" AND d.id=?", client.id, client.digest, id).Scan(&encrypted, &event.Target, &event.Version)
	code := http.StatusOK
	var data []byte
	switch {
	case errors.Is(err, sql.ErrNoRows):
		code = http.StatusNotFound
	case err != nil:
		code = http.StatusInternalServerError
	default:
		if _, data, err = h.s.PublishedBundle(encrypted, id, event.Target, event.Version); err != nil {
			code = http.StatusInternalServerError
		} else {
			event.Result = "success"
		}
	}
	if r.Method == http.MethodGet {
		if err := store.RecordAudit(ctx, tx, event); err != nil {
			fail(w, 500)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		fail(w, 500)
		return
	}
	if code != http.StatusOK {
		fail(w, code)
		return
	}
	_, _ = w.Write(data)
}
