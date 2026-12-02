package store

import (
	"context"
	"database/sql"
)

type AuditEvent struct {
	ID, At, ClientID                                   int64
	Source, Actor, Action, Target, Version, IP, Result string
}

// Legacy downloads have only the client's name. Use the last recorded save or deletion
// as the boundary for matching that name, or the start of heartbeat monitoring when
// there is no lifecycle record. Earlier downloads remain in the global audit log.
const clientActivityMigration = `
ALTER TABLE clients ADD COLUMN last_request_ip TEXT NOT NULL DEFAULT '';
ALTER TABLE audit_events ADD COLUMN client_id INTEGER;
CREATE INDEX audit_by_client ON audit_events(client_id,id) WHERE client_id IS NOT NULL;

WITH last_name_change AS MATERIALIZED (
 SELECT target,MAX(id) AS boundary FROM audit_events
 WHERE source='admin' AND result='success' AND action IN ('clients.save','clients.delete')
 GROUP BY target
)
UPDATE audit_events AS e SET client_id=c.id
 FROM clients c JOIN client_heartbeats h ON h.client_id=c.id
 LEFT JOIN last_name_change l ON l.target=c.name
 WHERE e.source='client' AND e.action='certificates.download' AND e.actor=c.name
  AND (e.id>l.boundary OR (l.boundary IS NULL AND e.at>=h.monitored_since));

UPDATE clients AS c SET last_request_ip=COALESCE((
 SELECT e.ip FROM audit_events e JOIN client_heartbeats h ON h.client_id=e.client_id
 WHERE e.client_id=c.id AND e.at>h.last_seen_at ORDER BY e.id DESC LIMIT 1
),'');

INSERT INTO client_heartbeat_events(client_id,at,ip)
 SELECT client_id,last_seen_at,'' FROM client_heartbeats WHERE last_seen_at>0;
`

// RecordAudit can share a transaction with the operation it records.
func RecordAudit(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, e AuditEvent) error {
	_, err := db.ExecContext(ctx, `INSERT INTO audit_events(source,actor,action,target,version,ip,result,client_id)
		VALUES(?,?,?,?,?,?,?,NULLIF(?,0))`, e.Source, e.Actor, e.Action, e.Target, e.Version, e.IP, e.Result, e.ClientID)
	return err
}
