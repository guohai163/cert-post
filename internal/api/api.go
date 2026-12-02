// Package api exposes only authorized, currently usable certificate versions.
package api

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"certpanel/internal/store"
)

type handler struct{ s *store.Store }

func New(s *store.Store) http.Handler {
	h := handler{s}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/certificates", h.list)
	mux.HandleFunc("GET /api/v1/certificates/{id}/bundle", h.bundle)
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

func (h handler) authorize(w http.ResponseWriter, r *http.Request) (int64, bool) {
	kind, key, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	var id int64
	if strings.EqualFold(kind, "Bearer") && len(key) == 64 {
		if _, err := hex.DecodeString(key); err == nil {
			err = h.s.DB.QueryRowContext(r.Context(), "SELECT id FROM clients WHERE token_hash=? AND revoked=0 AND expires_at>?", store.TokenHash(key), time.Now().Unix()).Scan(&id)
			if err == nil {
				return id, true
			}
			if !errors.Is(err, sql.ErrNoRows) {
				fail(w, 500)
				return 0, false
			}
		}
	}
	w.Header().Set("WWW-Authenticate", `Bearer realm="certificates"`)
	fail(w, 401)
	return 0, false
}

// Recheck client state together with grants and the active version in a single snapshot.
const available = ` FROM domains d JOIN grants g ON g.domain_id=d.id JOIN clients c ON c.id=g.client_id
 WHERE c.id=? AND c.token_hash=? AND c.revoked=0 AND c.expires_at>unixepoch()
 AND d.bundle IS NOT NULL AND d.not_after>unixepoch()`

func keyDigest(r *http.Request) []byte {
	_, key, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	return store.TokenHash(key)
}

func (h handler) list(w http.ResponseWriter, r *http.Request) {
	id, ok := h.authorize(w, r)
	if !ok {
		return
	}
	rows, err := h.s.DB.QueryContext(r.Context(), "SELECT d.id,d.name,d.version,d.not_after"+available+" ORDER BY d.name", id, keyDigest(r))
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
	client, ok := h.authorize(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		fail(w, 404)
		return
	}
	var encrypted []byte
	var domain, version string
	err = h.s.DB.QueryRowContext(r.Context(), "SELECT d.bundle,d.name,d.version"+available+" AND d.id=?", client, keyDigest(r), id).Scan(&encrypted, &domain, &version)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 404)
		return
	}
	if err != nil {
		fail(w, 500)
		return
	}
	data, err := h.s.Open(encrypted)
	if err != nil {
		fail(w, 500)
		return
	}
	var b store.Bundle
	if json.Unmarshal(data, &b) != nil || b.ID != id || b.Domain != domain || b.Version != version || store.ValidateBundle(b, time.Now()) != nil {
		fail(w, 500)
		return
	}
	_, _ = w.Write(data)
}
