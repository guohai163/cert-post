// Package store owns the on-disk format and encryption of the control plane.
package store

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"certpanel/internal/protocol"
	_ "github.com/mattn/go-sqlite3"
)

//go:embed schema.sql
var schema string

type Certificate = protocol.Certificate
type Bundle = protocol.Bundle

func NormalizeDomain(s string) (string, error)     { return protocol.NormalizeDomain(s) }
func ValidateBundle(b Bundle, now time.Time) error { return protocol.ValidateBundle(b, now) }

func NormalizeACMEEmail(value string) (string, error) {
	value = strings.TrimSpace(value)
	address, err := mail.ParseAddress(value)
	if err != nil || address.Address != value || len(value) > 254 {
		return "", errors.New("请输入有效的 ACME 联系邮箱。")
	}
	at := strings.LastIndexByte(value, '@')
	return value[:at+1] + strings.ToLower(value[at+1:]), nil
}

type DNSSecret struct {
	Token           string `json:"token,omitempty"`
	AccessKeyID     string `json:"access_key_id,omitempty"`
	AccessKeySecret string `json:"access_key_secret,omitempty"`
	SecretID        string `json:"secret_id,omitempty"`
	SecretKey       string `json:"secret_key,omitempty"`
}

type Store struct {
	DB   *sql.DB
	aead cipher.AEAD
}

func New(path string, master []byte) (*Store, error) {
	if len(master) != 32 {
		return nil, errors.New("数据主密钥必须为 32 字节")
	}
	block, err := aes.NewCipher(master)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, err
	}
	if err = file.Close(); err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: "_foreign_keys=on&_busy_timeout=5000&_journal_mode=WAL&_synchronous=FULL&_txlock=immediate"}
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	s := &Store{DB: db, aead: aead}
	if err = s.init(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) init() error {
	ctx := context.Background()
	conn, err := s.DB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Rebuilding credentials requires foreign keys off on this connection before BEGIN.
	if _, err = conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF"); err != nil {
		return err
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.Exec(schema); err != nil {
		return err
	}
	var hasEmail bool
	if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_table_info('domains') WHERE name='acme_email')").Scan(&hasEmail); err != nil {
		return err
	}
	if !hasEmail {
		if _, err = tx.Exec(`ALTER TABLE domains ADD COLUMN acme_email TEXT NOT NULL DEFAULT '';
			ALTER TABLE domains ADD COLUMN issued_account TEXT NOT NULL DEFAULT '';`); err != nil {
			return err
		}
	}
	var hasDirectory bool
	if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_table_info('domains') WHERE name='issued_directory')").Scan(&hasDirectory); err != nil {
		return err
	}
	if !hasDirectory {
		if _, err = tx.Exec("ALTER TABLE domains ADD COLUMN issued_directory TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	var hasClientActivity bool
	if err = tx.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_table_info('clients') WHERE name='last_request_ip')").Scan(&hasClientActivity); err != nil {
		return err
	}
	if !hasClientActivity {
		if _, err = tx.Exec(clientActivityMigration); err != nil {
			return err
		}
	}
	const marker = "certpanel/master-key/v1"
	var value []byte
	err = tx.QueryRow("SELECT value FROM metadata WHERE name='key_check'").Scan(&value)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		value, err = s.Seal([]byte(marker))
		if err == nil {
			_, err = tx.Exec("INSERT INTO metadata(name,value) VALUES ('key_check',?)", value)
		}
	case err == nil:
		plain, openErr := s.Open(value)
		if openErr != nil || !bytes.Equal(plain, []byte(marker)) {
			return errors.New("数据主密钥与数据库不匹配")
		}
	}
	if err != nil {
		return err
	}
	if err = migrateDNSProviders(tx); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, "PRAGMA foreign_keys=ON")
	return err
}

func migrateDNSProviders(tx *sql.Tx) error {
	var definition string
	if err := tx.QueryRow("SELECT sql FROM sqlite_schema WHERE name='credentials' AND type='table'").Scan(&definition); err != nil {
		return err
	}
	if strings.Contains(definition, "'dnspod'") {
		return nil
	}
	if _, err := tx.Exec(`CREATE TABLE credentials_new (
		id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
		provider TEXT NOT NULL CHECK(provider IN ('cloudflare','alidns','dnspod')), secret BLOB NOT NULL
	);
	INSERT INTO credentials_new(id,name,provider,secret) SELECT id,name,provider,secret FROM credentials;
	DELETE FROM sqlite_sequence WHERE name='credentials_new';
	UPDATE sqlite_sequence SET name='credentials_new' WHERE name='credentials';
	DROP TABLE credentials;
	ALTER TABLE credentials_new RENAME TO credentials;`); err != nil {
		return err
	}
	var invalid bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check('domains'))").Scan(&invalid); err != nil {
		return err
	}
	if invalid {
		return errors.New("DNS 凭据迁移后存在无效的域名关联")
	}
	return nil
}

func (s *Store) Seal(value []byte) ([]byte, error) { return s.aead.Seal(nil, nil, value, nil), nil }
func (s *Store) Open(value []byte) ([]byte, error) {
	if len(value) < s.aead.Overhead() {
		return nil, errors.New("无效的加密数据")
	}
	return s.aead.Open(nil, nil, value, nil)
}
func NewToken() (string, error) {
	var b [32]byte
	_, err := rand.Read(b[:])
	return hex.EncodeToString(b[:]), err
}
func TokenHash(token string) []byte { digest := sha256.Sum256([]byte(token)); return digest[:] }

// Expiry clamps month-end dates to the last day of the destination calendar month.
func Expiry(now time.Time, months int) (time.Time, error) {
	if months != 3 && months != 6 && months != 9 && months != 12 {
		return time.Time{}, errors.New("有效期须选择 3、6、9 或 12 个月")
	}
	y, m, d := now.Date()
	start := time.Date(y, m+time.Month(months), 1, now.Hour(), now.Minute(), now.Second(), now.Nanosecond(), now.Location())
	last := start.AddDate(0, 1, -1).Day()
	return start.AddDate(0, 0, min(d, last)-1), nil
}

// PublishedBundle opens and checks a certificate snapshot against its database identity.
func (s *Store) PublishedBundle(sealed []byte, id int64, domain, version string) (Bundle, []byte, error) {
	var bundle Bundle
	plain, err := s.Open(sealed)
	if err != nil {
		return bundle, nil, err
	}
	if err := json.Unmarshal(plain, &bundle); err != nil {
		return bundle, nil, err
	}
	if bundle.ID != id || bundle.Domain != domain || bundle.Version != version {
		return bundle, nil, errors.New("certificate bundle identity mismatch")
	}
	if err := ValidateBundle(bundle, time.Now()); err != nil {
		return bundle, nil, err
	}
	return bundle, plain, nil
}
