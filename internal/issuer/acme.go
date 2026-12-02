package issuer

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net/http"
	"time"

	"certpanel/internal/store"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"
	legolog "github.com/go-acme/lego/v4/log"
	"github.com/go-acme/lego/v4/registration"
)

func init() { legolog.Logger = log.New(io.Discard, "", 0) }

type account struct {
	Email        string
	Key          []byte // SEC1 DER, inside the encrypted accounts.data column.
	Registration *registration.Resource
	private      *ecdsa.PrivateKey
}

func (a *account) GetEmail() string                        { return a.Email }
func (a *account) GetRegistration() *registration.Resource { return a.Registration }
func (a *account) GetPrivateKey() crypto.PrivateKey        { return a.private }

// Bind the upstream client's ACME requests to this worker's shutdown context.
type transport struct {
	ctx  context.Context
	base http.RoundTripper
}

func (t transport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancel(req.Context())
	stop := context.AfterFunc(t.ctx, cancel)
	res, err := t.base.RoundTrip(req.Clone(ctx))
	if err != nil {
		stop()
		cancel()
		return nil, err
	}
	res.Body = &cancelBody{ReadCloser: res.Body, finish: func() { stop(); cancel() }}
	return res, nil
}

type cancelBody struct {
	io.ReadCloser
	finish func()
}

func (c *cancelBody) Close() error { defer c.finish(); return c.ReadCloser.Close() }

func (w *Worker) migrateAccount(legacyEmail string) error {
	tx, err := w.store.DB.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.Exec("INSERT OR IGNORE INTO metadata(name,value) VALUES ('domain-acme-email','1')")
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil || count == 0 {
		return err
	}
	rows, err := tx.Query("SELECT directory,data FROM accounts")
	if err != nil {
		return err
	}
	defer rows.Close()
	email := legacyEmail
	for rows.Next() {
		var directory string
		var blob []byte
		var a account
		if err := rows.Scan(&directory, &blob); err != nil {
			return err
		}
		if err := w.decode(blob, &a); err != nil {
			return err
		}
		registeredEmail, err := store.NormalizeACMEEmail(a.Email)
		if err != nil {
			return err
		}
		a.Email = registeredEmail
		blob, err = w.encode(&a)
		if err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO acme_accounts(directory,email,data) VALUES(?,?,?)", directory, registeredEmail, blob); err != nil {
			return err
		}
		if directory == w.directory {
			email = registeredEmail
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if email != "" {
		email, err = store.NormalizeACMEEmail(email)
		if err != nil {
			return err
		}
		if _, err = tx.Exec("UPDATE domains SET acme_email=? WHERE acme_email=''", email); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (w *Worker) contextClient(ctx context.Context) *http.Client {
	hc := *w.httpClient
	base := hc.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	hc.Transport = transport{ctx, base}
	return &hc
}

func (w *Worker) client(ctx context.Context, email string) (*lego.Client, string, error) {
	var sealed []byte
	var a account
	err := w.store.DB.QueryRowContext(ctx, "SELECT data FROM acme_accounts WHERE directory=? AND email=?", w.directory, email).Scan(&sealed)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		a.Email = email
		a.private, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, "", err
		}
		a.Key, err = x509.MarshalECPrivateKey(a.private)
		if err != nil {
			return nil, "", err
		}
		// Keep the same account key if registration succeeds remotely but the
		// process stops before it receives or persists the account URI.
		if err = w.saveAccount(ctx, &a); err != nil {
			return nil, "", err
		}
	case err != nil:
		return nil, "", err
	default:
		if err = w.decode(sealed, &a); err != nil {
			return nil, "", err
		}
		a.private, err = x509.ParseECPrivateKey(a.Key)
		if err != nil {
			return nil, "", err
		}
	}
	client, err := lego.NewClient(&lego.Config{CADirURL: w.directory, User: &a, UserAgent: "certpanel", HTTPClient: w.contextClient(ctx), Certificate: lego.CertificateConfig{KeyType: certcrypto.EC256, Timeout: 2 * time.Minute}})
	if err != nil {
		return nil, "", err
	}
	if a.Registration == nil {
		a.Registration, err = client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, "", err
		}
		if err = w.saveAccount(ctx, &a); err != nil {
			return nil, "", err
		}
	}
	return client, a.Registration.URI, nil
}
func (w *Worker) saveAccount(ctx context.Context, a *account) error {
	blob, err := w.encode(a)
	if err != nil {
		return err
	}
	_, err = w.store.DB.ExecContext(ctx, `INSERT INTO acme_accounts(directory,email,data) VALUES(?,?,?)
		ON CONFLICT(directory,email) DO UPDATE SET data=excluded.data`, w.directory, a.Email, blob)
	return err
}

func (w *Worker) issue(ctx context.Context, j *job) (store.Bundle, error) {
	var b store.Bundle
	if err := w.cleanRecords(ctx, "domain_id=?", j.id); err != nil {
		return b, errors.New("清理上次 DNS 验证记录失败，请检查 DNS 权限")
	}
	api, err := w.provider(j.provider, j.secret)
	if err != nil {
		return b, errors.New("DNS 凭据无效，请重新配置")
	}
	client, accountURI, err := w.client(ctx, j.email)
	if err != nil {
		return b, errors.New("ACME 账户注册或连接失败，请检查 CA 地址和联系邮箱")
	}
	provider := &dnsChallenge{w: w, job: *j, api: api, resolve: w.resolve}
	if err = client.Challenge.SetDNS01Provider(provider, w.checkOptions...); err != nil {
		return b, errors.New("DNS-01 配置无效")
	}
	req := certificate.ObtainRequest{Domains: []string{j.name, "*." + j.name}, Bundle: true}
	if len(j.previous) > 0 && j.issuedAccount == accountURI {
		var prev store.Bundle
		if err = w.decode(j.previous, &prev); err != nil {
			return b, errors.New("无法读取之前的证书")
		}
		if old, e := parseLeaf(prev.Cert); e == nil {
			req.ReplacesCertID, _ = certificate.MakeARICertID(old)
		}
	}
	resource, orderErr := client.Certificate.Obtain(req)
	if err = w.cleanRecords(ctx, "domain_id=?", j.id); err != nil {
		return b, errors.New("DNS 验证记录清理失败，请检查 DNS 权限")
	}
	if orderErr != nil {
		return b, safeOrderError(orderErr)
	}
	block, chain := pem.Decode(resource.Certificate)
	if block == nil {
		return b, errors.New("证书机构返回无效 PEM")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return b, errors.New("证书机构返回无效证书")
	}
	sum := sha256.Sum256(leaf.Raw)
	b.Certificate = store.Certificate{ID: j.id, Domain: j.name, ExpiresAt: leaf.NotAfter, Version: hex.EncodeToString(sum[:])}
	b.Cert = string(pem.EncodeToMemory(block))
	b.Chain = string(chain)
	b.Fullchain = b.Cert + b.Chain
	b.Privkey = string(resource.PrivateKey)
	j.issuedAccount = accountURI
	return b, nil
}
func parseLeaf(cert string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(cert))
	if block == nil {
		return nil, errors.New("无效的证书 PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}
func fallback(leaf *x509.Certificate) time.Time {
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	remaining := lifetime / 3
	if lifetime < 10*24*time.Hour {
		remaining = lifetime / 2
	}
	return leaf.NotAfter.Add(-remaining)
}
func suggestedRenewal(client *lego.Client, leaf *x509.Certificate, now, prior time.Time) (time.Time, bool) {
	info, err := client.Certificate.GetRenewalInfo(certificate.RenewalInfoRequest{Cert: leaf})
	if err != nil {
		return time.Time{}, false
	}
	window := info.SuggestedWindow
	if window.Start.IsZero() || !window.End.After(window.Start) || window.End.After(leaf.NotAfter) {
		return time.Time{}, false
	}
	if !prior.Before(window.Start) && prior.Before(window.End) {
		return prior, true
	}
	if at := info.ShouldRenewAt(now, leaf.NotAfter.Sub(now)); at != nil {
		return *at, true
	}
	return time.Time{}, false
}
