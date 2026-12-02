package issuer

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	"certpanel/internal/store"
	"github.com/go-acme/lego/v4/acme"
	acmeapi "github.com/go-acme/lego/v4/acme/api"
)

type revocation struct {
	id                                     int64
	domain, version, directory, accountURI string
	bundle                                 []byte
	attempts                               int
}

func (w *Worker) revokeNext(ctx context.Context) (bool, error) {
	var r revocation
	err := w.store.DB.QueryRowContext(ctx, `SELECT d.id,d.name,d.version,d.issued_directory,d.issued_account,d.bundle,r.attempts
		FROM certificate_revocations r JOIN domains d ON d.id=r.domain_id AND d.version=r.version
		WHERE r.confirmed_at=0 AND r.retry_at<=unixepoch() ORDER BY r.retry_at,d.id LIMIT 1`).
		Scan(&r.id, &r.domain, &r.version, &r.directory, &r.accountURI, &r.bundle, &r.attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	callCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	err = w.revoke(callCtx, r)
	if ctx.Err() != nil {
		return false, ctx.Err()
	}

	tx, txErr := w.store.DB.BeginTx(ctx, nil)
	if txErr != nil {
		return false, txErr
	}
	defer tx.Rollback()
	event := store.AuditEvent{Source: "system", Action: "certificates.revoke", Target: r.domain, Version: r.version, Result: "success"}
	if err != nil {
		event.Result = "failed"
		retry := time.Now().Add(min(6*time.Hour, time.Minute<<min(r.attempts, 9))).Unix()
		_, txErr = tx.ExecContext(ctx, "UPDATE certificate_revocations SET retry_at=?,attempts=attempts+1 WHERE domain_id=? AND version=?", retry, r.id, r.version)
	} else {
		_, txErr = tx.ExecContext(ctx, "UPDATE certificate_revocations SET confirmed_at=unixepoch() WHERE domain_id=? AND version=?", r.id, r.version)
		if txErr == nil {
			_, txErr = tx.ExecContext(ctx, `UPDATE domains SET bundle=NULL,renew_at=0,last_result='证书已吊销'
				WHERE id=? AND version=?`, r.id, r.version)
		}
	}
	if txErr != nil {
		return false, txErr
	}
	if err := store.RecordAudit(ctx, tx, event); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func (w *Worker) revoke(ctx context.Context, r revocation) error {
	var bundle store.Bundle
	if err := w.decode(r.bundle, &bundle); err != nil {
		return err
	}
	pair, err := tls.X509KeyPair([]byte(bundle.Cert), []byte(bundle.Privkey))
	if err != nil {
		return err
	}
	der := pair.Certificate[0]
	sum := sha256.Sum256(der)
	if bundle.ID != r.id || bundle.Domain != r.domain || bundle.Version != r.version || hex.EncodeToString(sum[:]) != r.version {
		return errors.New("certificate version mismatch")
	}
	directory, kid, key, err := w.revocationSigner(ctx, r, pair.PrivateKey)
	if err != nil {
		return err
	}
	client, err := acmeapi.New(w.contextClient(ctx), "certpanel", directory, kid, key)
	if err != nil {
		return err
	}
	err = client.Certificates.Revoke(acme.RevokeCertMessage{Certificate: base64.RawURLEncoding.EncodeToString(der)})
	var problem *acme.ProblemDetails
	if errors.As(err, &problem) && problem.Type == "urn:ietf:params:acme:error:alreadyRevoked" {
		return nil
	}
	return err
}

func (w *Worker) revocationSigner(ctx context.Context, r revocation, certificateKey crypto.PrivateKey) (directory, kid string, key crypto.PrivateKey, err error) {
	// Find the account that issued this version even if its domain email or the CA setting has changed.
	if r.accountURI != "" {
		rows, err := w.store.DB.QueryContext(ctx, "SELECT directory,data FROM acme_accounts WHERE ?='' OR directory=?", r.directory, r.directory)
		if err != nil {
			return "", "", nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var directory string
			var sealed []byte
			if err := rows.Scan(&directory, &sealed); err != nil {
				return "", "", nil, err
			}
			var a account
			if err := w.decode(sealed, &a); err != nil {
				return "", "", nil, err
			}
			if a.Registration != nil && a.Registration.URI == r.accountURI {
				key, err := x509.ParseECPrivateKey(a.Key)
				return directory, r.accountURI, key, err
			}
		}
		if err := rows.Err(); err != nil {
			return "", "", nil, err
		}
	}
	directory = r.directory
	if directory == "" {
		directory = w.directory
	}
	return directory, "", certificateKey, nil
}
