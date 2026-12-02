package store

import (
	"context"
	"database/sql"
)

type AuditEvent struct {
	ID, At                                             int64
	Source, Actor, Action, Target, Version, IP, Result string
}

// RecordAudit can share a transaction with the operation it records.
func RecordAudit(ctx context.Context, db interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, e AuditEvent) error {
	_, err := db.ExecContext(ctx, `INSERT INTO audit_events(source,actor,action,target,version,ip,result)
		VALUES(?,?,?,?,?,?,?)`, e.Source, e.Actor, e.Action, e.Target, e.Version, e.IP, e.Result)
	return err
}
