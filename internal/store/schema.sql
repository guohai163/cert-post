CREATE TABLE IF NOT EXISTS metadata (name TEXT PRIMARY KEY,value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS credentials (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
 provider TEXT NOT NULL CHECK(provider IN ('cloudflare','alidns','dnspod')), secret BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS domains (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,
 credential_id INTEGER NOT NULL REFERENCES credentials(id) ON DELETE RESTRICT,
 auto INTEGER NOT NULL DEFAULT 1 CHECK(auto IN (0,1)),
 version TEXT NOT NULL DEFAULT '',not_after INTEGER NOT NULL DEFAULT 0,
 renew_at INTEGER NOT NULL DEFAULT 0,ari_checked INTEGER NOT NULL DEFAULT 0,
 bundle BLOB, last_result TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS clients (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,token_hash BLOB NOT NULL UNIQUE,
 expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0 CHECK(revoked IN (0,1))
);
CREATE TABLE IF NOT EXISTS client_heartbeats (
 client_id INTEGER PRIMARY KEY REFERENCES clients(id) ON DELETE CASCADE,
 monitored_since INTEGER NOT NULL DEFAULT (unixepoch()),
 last_seen_at INTEGER NOT NULL DEFAULT 0
);
CREATE TRIGGER IF NOT EXISTS track_client_heartbeat AFTER INSERT ON clients BEGIN
 INSERT INTO client_heartbeats(client_id) VALUES (NEW.id);
END;
INSERT OR IGNORE INTO client_heartbeats(client_id) SELECT id FROM clients;
CREATE TABLE IF NOT EXISTS client_heartbeat_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
 at INTEGER NOT NULL DEFAULT (unixepoch()),
 ip TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS heartbeats_by_client ON client_heartbeat_events(client_id,id);
CREATE TABLE IF NOT EXISTS grants (
 client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
 domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
 PRIMARY KEY(client_id, domain_id)
);
CREATE TABLE IF NOT EXISTS jobs (
 domain_id INTEGER PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
 run_at INTEGER NOT NULL, attempt INTEGER NOT NULL DEFAULT 0,
 state TEXT NOT NULL DEFAULT 'queued' CHECK(state IN ('queued','running')),
 manual INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS accounts (directory TEXT PRIMARY KEY,data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS acme_accounts (
 directory TEXT NOT NULL,email TEXT NOT NULL,data BLOB NOT NULL,
 PRIMARY KEY(directory,email)
);
CREATE TABLE IF NOT EXISTS certificate_revocations (
 domain_id INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
 version TEXT NOT NULL,
 requested_at INTEGER NOT NULL,
 confirmed_at INTEGER NOT NULL DEFAULT 0,
 retry_at INTEGER NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(domain_id,version)
);
CREATE INDEX IF NOT EXISTS revocations_pending ON certificate_revocations(retry_at) WHERE confirmed_at=0;
CREATE TABLE IF NOT EXISTS audit_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 at INTEGER NOT NULL DEFAULT (unixepoch()),
 source TEXT NOT NULL,
 actor TEXT NOT NULL,
 action TEXT NOT NULL,
 target TEXT NOT NULL,
 version TEXT NOT NULL,
 ip TEXT NOT NULL,
 result TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_by_source ON audit_events(source,id);
