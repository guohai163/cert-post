// Package issuer issues and renews certificates with ACME DNS-01.
package issuer

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"certpanel/internal/store"
	"github.com/go-acme/lego/v4/challenge/dns01"
)

// The journal is committed before the provider writes a TXT record. A restart
// between the provider's response and our database write can therefore recover
// even without a record ID. The exact random challenge value identifies the record.
const journalSchema = `CREATE TABLE IF NOT EXISTS challenges (
 domain_id INTEGER NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL, zone TEXT NOT NULL,
 provider TEXT NOT NULL, secret BLOB NOT NULL, record_id TEXT NOT NULL DEFAULT '',
 retry_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(domain_id,value))`

type recordAPI interface {
	Create(context.Context, record) (string, error)
	Remove(context.Context, record) error
}
type record struct {
	domainID                        int64
	name, value, zone, provider, id string
	secret                          []byte
}

func (r record) rr() string {
	if r.zone == r.name {
		return "@"
	}
	return strings.TrimSuffix(r.name, "."+r.zone)
}

type dnsChallenge struct {
	w       *Worker
	job     job
	api     recordAPI
	resolve func(string, string) (string, string, string, error)
}

func resolveRecord(domain, keyAuth string) (string, string, string, error) {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	soa, err := dns01.FindZoneByFqdn(info.EffectiveFQDN)
	if err != nil {
		return "", "", "", err
	}
	return dns01.UnFqdn(info.EffectiveFQDN), dns01.UnFqdn(soa), info.Value, nil
}

func (p *dnsChallenge) Present(domain, token, keyAuth string) error {
	name, zone, value, err := p.resolve(domain, keyAuth)
	if err != nil {
		return errors.New("查询 DNS 权威区域失败")
	}
	r := record{domainID: p.job.id, name: name, zone: zone, value: value, provider: p.job.provider, secret: p.job.secret}
	_, err = p.w.store.DB.Exec(`INSERT INTO challenges(domain_id,name,value,zone,provider,secret) VALUES(?,?,?,?,?,?)`, r.domainID, name, value, zone, r.provider, r.secret)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	id, err := p.api.Create(ctx, r)
	if err != nil {
		return err
	}
	if id == "" {
		return errors.New("DNS 服务未返回记录 ID")
	}
	_, err = p.w.store.DB.Exec("UPDATE challenges SET record_id=? WHERE domain_id=? AND value=?", id, r.domainID, value)
	return err
}
func (p *dnsChallenge) Timeout() (time.Duration, time.Duration) { return p.w.propagation, p.w.poll }
func (p *dnsChallenge) CleanUp(domain, token, keyAuth string) error {
	// The digest is independent of DNS resolution, which can itself fail during cleanup.
	value := challengeValue(keyAuth)
	return p.w.cleanRecords(context.Background(), "domain_id=? AND value=?", p.job.id, value)
}

func (w *Worker) cleanRecords(ctx context.Context, where string, args ...any) error {
	rows, err := w.store.DB.QueryContext(ctx, `SELECT domain_id,name,value,zone,provider,secret,record_id FROM challenges WHERE `+where, args...)
	if err != nil {
		return err
	}
	var records []record
	for rows.Next() {
		var r record
		if err = rows.Scan(&r.domainID, &r.name, &r.value, &r.zone, &r.provider, &r.secret, &r.id); err != nil {
			rows.Close()
			return err
		}
		records = append(records, r)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	var failures []error
	for _, r := range records {
		err = w.cleanOne(ctx, r)
		if err != nil {
			failures = append(failures, err)
			if _, e := w.store.DB.ExecContext(ctx, "UPDATE challenges SET retry_at=? WHERE domain_id=? AND value=?", time.Now().Add(10*time.Minute).Unix(), r.domainID, r.value); e != nil {
				return e
			}
		}
	}
	return errors.Join(failures...)
}

func (w *Worker) cleanOne(ctx context.Context, r record) error {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	remove := func(secret []byte) error {
		api, err := w.provider(r.provider, secret)
		if err != nil {
			return err
		}
		return api.Remove(ctx, r)
	}
	if err := remove(r.secret); err != nil {
		// A rotated credential can still have access to the same zone.
		var current []byte
		e := w.store.DB.QueryRowContext(ctx, `SELECT c.secret FROM domains d JOIN credentials c ON c.id=d.credential_id WHERE d.id=? AND c.provider=? AND c.secret!=?`, r.domainID, r.provider, r.secret).Scan(&current)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return e
		}
		if e != nil || remove(current) != nil {
			return fmt.Errorf("清理 %s 的验证记录失败", r.name)
		}
	}
	_, err := w.store.DB.ExecContext(ctx, "DELETE FROM challenges WHERE domain_id=? AND value=?", r.domainID, r.value)
	return err
}

func (w *Worker) provider(name string, secret []byte) (recordAPI, error) {
	var credentials store.DNSSecret
	if err := w.decode(secret, &credentials); err != nil {
		return nil, err
	}
	return w.dnsAPI(name, credentials)
}
