package issuer

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"certpanel/internal/store"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
)

type Worker struct {
	store             *store.Store
	directory         string
	httpClient        *http.Client
	dnsAPI            func(string, store.DNSSecret) (recordAPI, error)
	resolve           func(string, string) (string, string, string, error)
	checkOptions      []dns01.ChallengeOption
	propagation, poll time.Duration
}

func New(s *store.Store, legacyEmail, directory string) (*Worker, error) {
	if directory == "" {
		directory = lego.LEDirectoryProduction
	}
	u, err := url.Parse(directory)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, errors.New("ACME 服务地址必须为 HTTPS")
	}
	if _, err = s.DB.Exec(journalSchema); err != nil {
		return nil, err
	}
	w := &Worker{store: s, directory: directory, dnsAPI: newDNSAPI, resolve: resolveRecord, propagation: 4 * time.Minute, poll: 5 * time.Second, httpClient: &http.Client{Timeout: 45 * time.Second}}
	if err = w.migrateAccount(legacyEmail); err != nil {
		return nil, err
	}
	return w, nil
}

func (w *Worker) decode(data []byte, out any) error {
	plain, err := w.store.Open(data)
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, out)
}
func (w *Worker) encode(in any) ([]byte, error) {
	data, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	return w.store.Seal(data)
}

// Run is owned by the sole process holding the service lock for this data directory.
func (w *Worker) Run(ctx context.Context) error {
	if _, err := w.store.DB.ExecContext(ctx, "UPDATE jobs SET state='queued' WHERE state='running'"); err != nil {
		return err
	}
	for ctx.Err() == nil {
		did, err := w.step(ctx)
		if ctx.Err() != nil {
			break
		}
		if err != nil {
			return err
		}
		if did {
			continue
		}
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
	}
	return nil
}

type job struct {
	id               int64
	name, provider   string
	email            string
	issuedAccount    string
	attempt          int
	secret, previous []byte
}

func (w *Worker) claim(ctx context.Context) (job, error) {
	var j job
	tx, err := w.store.DB.BeginTx(ctx, nil)
	if err != nil {
		return j, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "DELETE FROM jobs WHERE state='queued' AND manual=0 AND domain_id IN (SELECT id FROM domains WHERE auto=0)"); err != nil {
		return j, err
	}
	now := time.Now().Unix()
	if _, err = tx.ExecContext(ctx, `INSERT OR IGNORE INTO jobs(domain_id,run_at) SELECT id,? FROM domains WHERE auto=1 AND acme_email<>'' AND (version='' OR renew_at<=?)`, now, now); err != nil {
		return j, err
	}
	err = tx.QueryRowContext(ctx, `SELECT j.domain_id,d.name,c.provider,c.secret,j.attempt,d.bundle,d.acme_email,d.issued_account
 FROM jobs j JOIN domains d ON d.id=j.domain_id JOIN credentials c ON c.id=d.credential_id
 WHERE j.state='queued' AND d.acme_email<>'' AND j.run_at<=? ORDER BY j.run_at,j.domain_id LIMIT 1`, now).Scan(&j.id, &j.name, &j.provider, &j.secret, &j.attempt, &j.previous, &j.email, &j.issuedAccount)
	if errors.Is(err, sql.ErrNoRows) {
		if e := tx.Commit(); e != nil {
			return j, e
		}
		return j, sql.ErrNoRows
	}
	if err != nil {
		return j, err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE jobs SET state='running' WHERE domain_id=?", j.id); err != nil {
		return j, err
	}
	return j, tx.Commit()
}
func (w *Worker) step(ctx context.Context) (bool, error) {
	// Process expired cleanup reservations, including records left behind by a
	// deleted domain or a crash between the provider request and saving its ID.
	if err := w.cleanRecords(ctx, "retry_at<=?", time.Now().Unix()); err != nil && ctx.Err() == nil {
		log.Print("部分 DNS 验证记录清理失败，已计划重试")
	}
	if handled, err := w.revokeNext(ctx); handled || err != nil {
		return handled, err
	}
	j, err := w.claim(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return w.refreshNext(ctx)
	}
	if err != nil {
		return false, err
	}
	bundle, err := w.issue(ctx, &j)
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if err != nil {
		return true, w.retry(ctx, j, err)
	}
	if err = store.ValidateBundle(bundle, time.Now()); err != nil {
		return true, w.retry(ctx, j, errors.New("签发结果的证书、域名、证书链或私钥校验失败"))
	}
	blob, err := w.encode(bundle)
	if err != nil {
		return false, err
	}
	leaf, err := parseLeaf(bundle.Cert)
	if err != nil {
		return false, err
	}
	renewAt := fallback(leaf)
	tx, err := w.store.DB.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `UPDATE domains SET version=?,not_after=?,renew_at=?,ari_checked=0,bundle=?,issued_account=?,issued_directory=?,last_result='签发成功' WHERE id=?`, bundle.Version, bundle.ExpiresAt.Unix(), renewAt.Unix(), blob, j.issuedAccount, w.directory, j.id); err != nil {
		return false, err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM jobs WHERE domain_id=?", j.id); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func (w *Worker) retry(ctx context.Context, j job, cause error) error {
	delay := min(6*time.Hour, time.Minute<<min(j.attempt, 9))
	tx, err := w.store.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	next := time.Now().UTC().Add(delay)
	if _, err = tx.ExecContext(ctx, "UPDATE jobs SET state='queued',attempt=attempt+1,run_at=? WHERE domain_id=?", next.Unix(), j.id); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE domains SET last_result=? WHERE id=?", fmt.Sprintf("%s，%s 重试", cause.Error(), next.Format(time.RFC3339)), j.id); err != nil {
		return err
	}
	return tx.Commit()
}

func (w *Worker) refreshNext(ctx context.Context) (bool, error) {
	var id, previous, checked int64
	var data []byte
	var email string
	now := time.Now().UTC()
	err := w.store.DB.QueryRowContext(ctx, `SELECT id,bundle,renew_at,ari_checked,acme_email FROM domains WHERE auto=1 AND acme_email<>'' AND bundle IS NOT NULL AND ari_checked<=? ORDER BY ari_checked LIMIT 1`, now.Add(-12*time.Hour).Unix()).Scan(&id, &data, &previous, &checked, &email)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var bundle store.Bundle
	if err = w.decode(data, &bundle); err != nil {
		return false, err
	}
	leaf, err := parseLeaf(bundle.Cert)
	if err != nil {
		return false, err
	}
	at := fallback(leaf)
	prior := time.Unix(previous, 0)
	// Preserve an earlier CA instruction while the renewal service is unavailable.
	if checked > 0 && previous > 0 && prior.Before(at) {
		at = prior
	}
	if client, _, e := w.client(ctx, email); e == nil {
		if suggested, ok := suggestedRenewal(client, leaf, now, prior); ok {
			at = suggested
		}
	}
	_, err = w.store.DB.ExecContext(ctx, "UPDATE domains SET ari_checked=?,renew_at=? WHERE id=? AND version=?", now.Unix(), at.Unix(), id, bundle.Version)
	return true, err
}

// Categorize upstream messages before writing state. ACME/DNS errors can
// include request details, challenge values and provider credentials.
func safeOrderError(err error) error {
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "propagation"):
		return errors.New("DNS 验证记录传播超时，请检查权威 DNS")
	case strings.Contains(text, "presenting token"):
		return errors.New("写入 DNS 验证记录失败，请检查凭据权限与域名绑定")
	case strings.Contains(text, "ratelimited"):
		return errors.New("证书机构签发限额已触发")
	case strings.Contains(text, "caa"):
		return errors.New("域名 CAA 记录不允许签发")
	default:
		return errors.New("ACME 订单验证或签发失败，请检查域名解析及 CA 可用性")
	}
}
