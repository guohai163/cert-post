package admin

import (
	"context"
	"net/http"
	"strconv"

	"certpanel/internal/store"
)

type clientActivity struct {
	Heartbeat bool
	URL, Next string
	Older     bool
	Events    []store.AuditEvent
}

func (s *server) clientActivityPage(w http.ResponseWriter, r *http.Request, v view) {
	query := r.URL.Query()
	id, err := idParam(query, "view")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var before int64
	if query.Has("before") {
		before, err = idParam(query, "before")
		if err != nil {
			http.NotFound(w, r)
			return
		}
	}
	v.Title = "客户机详情"
	v.Client.ID = id
	ctx := r.Context()
	if err := s.store.DB.QueryRowContext(ctx, "SELECT name FROM clients WHERE id=?", id).Scan(&v.Client.Name); err != nil {
		s.report(w, r, v.Section, v.CSRF, err)
		return
	}
	activity := &clientActivity{
		Heartbeat: query.Get("tab") == "heartbeat",
		URL:       "/clients?view=" + strconv.FormatInt(id, 10),
		Older:     before > 0,
	}
	if activity.Heartbeat {
		activity.URL += "&tab=heartbeat"
	}
	if err := s.loadClientActivity(ctx, activity, id, before); err != nil {
		s.report(w, r, v.Section, v.CSRF, err)
		return
	}
	v.ClientActivity = activity
	s.note(r, store.AuditEvent{Source: "admin", Action: "view", Target: v.Client.Name, IP: s.ip(r), Result: "success"})
	s.render(w, r, http.StatusOK, "panel", v)
}

func (s *server) loadClientActivity(ctx context.Context, activity *clientActivity, id, before int64) error {
	const pageSize = 50
	stmt := `SELECT id,at,ip,target,version,result FROM audit_events
		WHERE client_id=? AND source='client' AND action='certificates.download'`
	if activity.Heartbeat {
		stmt = "SELECT id,at,ip,'','','success' FROM client_heartbeat_events WHERE client_id=?"
	}
	args := []any{id}
	if before > 0 {
		stmt += " AND id<?"
		args = append(args, before)
	}
	rows, err := s.store.DB.QueryContext(ctx, stmt+" ORDER BY id DESC LIMIT ?", append(args, pageSize+1)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if len(activity.Events) == pageSize {
			activity.Next = activity.URL + "&before=" + strconv.FormatInt(activity.Events[pageSize-1].ID, 10)
			break
		}
		var event store.AuditEvent
		if err := rows.Scan(&event.ID, &event.At, &event.IP, &event.Target, &event.Version, &event.Result); err != nil {
			return err
		}
		activity.Events = append(activity.Events, event)
	}
	return rows.Err()
}
