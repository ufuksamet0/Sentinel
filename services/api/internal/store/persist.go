package store

import (
	"context"
	"log"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Postgres persistence Phase 3: write-through + load-on-start.
// Memory is live; PG durable when DATABASE_URL set. Best-effort, never fatal.

func SyncToPostgres(m *Memory, databaseURL string) error {
	if databaseURL == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	m.mu.Lock()
	assets := vals(m.Assets)
	enroll := valsE(m.Enroll)
	srcs := valsS(m.Sources)
	events := append([]Event(nil), m.Events...)
	rules := valsR(m.Rules)
	rvers := append([]RuleVersion(nil), m.RuleVers...)
	dets := append([]Detection(nil), m.Detect...)
	finds := append([]Finding(nil), m.Findings...)
	jobs := valsJ(m.Jobs)
	incs := valsI(m.Incid)
	keys := valsK(m.Keys)
	audit := append([]string(nil), m.AuditTrail...)
	m.mu.Unlock()

	for _, a := range assets {
		if _, err := pool.Exec(ctx, `INSERT INTO assets(id,name,owner,revoked,created_at) VALUES($1,$2,$3,$4,$5) ON CONFLICT (id) DO UPDATE SET revoked=$4`, a.ID, a.Name, a.Owner, a.Revoked, a.CreatedAt); err != nil {
			return err
		}
	}
	for _, e := range enroll {
		if _, err := pool.Exec(ctx, `INSERT INTO enrollments(id,asset_id,token_hash,prefix,expires_at,revoked) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT (id) DO UPDATE SET revoked=$6`, e.ID, e.AssetID, e.TokenHash, e.Prefix, e.ExpiresAt, e.Revoked); err != nil {
			log.Printf("sync enroll: %v", err)
		}
	}
	for _, x := range srcs {
		if _, err := pool.Exec(ctx, `INSERT INTO event_sources(id,asset_id) VALUES($1,$2) ON CONFLICT (id) DO NOTHING`, x.ID, x.AssetID); err != nil {
			log.Printf("sync src: %v", err)
		}
	}
	for _, e := range events {
		if _, err := pool.Exec(ctx, `INSERT INTO events(id,source_id,event_id,ts,data) VALUES($1,$2,$3,$4,$5) ON CONFLICT (source_id,event_id) DO NOTHING`, e.ID, e.SourceID, e.EventID, e.TS, e.Data); err != nil {
			log.Printf("sync event: %v", err)
		}
	}
	for _, x := range rules {
		if _, err := pool.Exec(ctx, `INSERT INTO rules(id,name,level,selection,version,enabled,created_at) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (id) DO UPDATE SET enabled=$6,version=$5`, x.ID, x.Name, x.Level, x.Selection, x.Version, x.Enabled, x.CreatedAt); err != nil {
			log.Printf("sync rule: %v", err)
		}
	}
	for _, d := range dets {
		if _, err := pool.Exec(ctx, `INSERT INTO detections(id,rule_id,event_id,asset_id,severity,evidence,created_at) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (id) DO NOTHING`, d.ID, d.RuleID, d.EventID, d.AssetID, d.Severity, d.Evidence, d.CreatedAt); err != nil {
			log.Printf("sync det: %v", err)
		}
	}
	for _, j := range jobs {
		if _, err := pool.Exec(ctx, `INSERT INTO scan_jobs(id,target,status,backend,created_at) VALUES($1,$2,$3,$4,$5) ON CONFLICT (id) DO NOTHING`, j.ID, j.Target, j.Status, j.Backend, j.CreatedAt); err != nil {
			log.Printf("sync job: %v", err)
		}
	}
	for _, f := range finds {
		if _, err := pool.Exec(ctx, `INSERT INTO findings(id,job_id,severity,title,synthetic,created_at) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT (id) DO NOTHING`, f.ID, f.JobID, f.Severity, f.Title, f.Synthetic, f.CreatedAt); err != nil {
			log.Printf("sync finding: %v", err)
		}
	}
	for _, x := range incs {
		if _, err := pool.Exec(ctx, `INSERT INTO incidents(id,rule_id,asset_id,status,owner,created_at) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT (id) DO UPDATE SET status=$4,owner=$5`, x.ID, x.RuleID, x.AssetID, x.Status, x.Owner, x.CreatedAt); err != nil {
			log.Printf("sync inc: %v", err)
		}
	}
	_ = rvers
	_ = keys
	_ = audit
	for _, k := range keys {
		if _, err := pool.Exec(ctx, `INSERT INTO api_keys(id,name,hash,prefix,scopes,role,revoked,created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (id) DO UPDATE SET revoked=$7`, k.ID, k.Name, k.Hash, k.Prefix, k.Scopes, k.Role, k.Revoked, k.CreatedAt); err != nil {
			log.Printf("sync key: %v", err)
		}
	}
	return nil
}

func LoadFromPostgres(m *Memory, databaseURL string) error {
	if databaseURL == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()

	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM assets`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return SyncToPostgres(m, databaseURL)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if rows, err := pool.Query(ctx, `SELECT id,name,owner,revoked,created_at FROM assets`); err == nil {
		for rows.Next() {
			var a Asset
			if err := rows.Scan(&a.ID, &a.Name, &a.Owner, &a.Revoked, &a.CreatedAt); err == nil {
				m.Assets[a.ID] = a
			}
		}
		rows.Close()
	}
	if rows, err := pool.Query(ctx, `SELECT id,asset_id,token_hash,prefix,expires_at,revoked FROM enrollments`); err == nil {
		for rows.Next() {
			var e Enrollment
			if err := rows.Scan(&e.ID, &e.AssetID, &e.TokenHash, &e.Prefix, &e.ExpiresAt, &e.Revoked); err == nil {
				m.Enroll[e.ID] = e
			}
		}
		rows.Close()
	}
	if rows, err := pool.Query(ctx, `SELECT id,asset_id FROM event_sources`); err == nil {
		for rows.Next() {
			var x Source
			if err := rows.Scan(&x.ID, &x.AssetID); err == nil {
				m.Sources[x.ID] = x
			}
		}
		rows.Close()
	}
	if rows, err := pool.Query(ctx, `SELECT id,source_id,event_id,ts,data FROM events ORDER BY ts DESC LIMIT 2000`); err == nil {
		type row struct {
			e Event
			m map[string]any
		}
		var loaded []Event
		for rows.Next() {
			var e Event
			var data map[string]any
			if err := rows.Scan(&e.ID, &e.SourceID, &e.EventID, &e.TS, &data); err == nil {
				e.Data = data
				loaded = append(loaded, e)
				m.Seen[e.SourceID+"|"+e.EventID] = true
			}
		}
		rows.Close()
		for i := len(loaded) - 1; i >= 0; i-- {
			m.Events = append(m.Events, loaded[i])
		}
	}
	if rows, err := pool.Query(ctx, `SELECT id,name,level,selection,version,enabled,created_at FROM rules`); err == nil {
		for rows.Next() {
			var x Rule
			var sel map[string]any
			if err := rows.Scan(&x.ID, &x.Name, &x.Level, &sel, &x.Version, &x.Enabled, &x.CreatedAt); err == nil {
				x.Selection = sel
				m.Rules[x.ID] = x
			}
		}
		rows.Close()
	}
	if rows, err := pool.Query(ctx, `SELECT id,rule_id,event_id,asset_id,severity,evidence,created_at FROM detections ORDER BY created_at DESC LIMIT 500`); err == nil {
		var loaded []Detection
		for rows.Next() {
			var d Detection
			if err := rows.Scan(&d.ID, &d.RuleID, &d.EventID, &d.AssetID, &d.Severity, &d.Evidence, &d.CreatedAt); err == nil {
				loaded = append(loaded, d)
			}
		}
		rows.Close()
		for i := len(loaded) - 1; i >= 0; i-- {
			m.Detect = append(m.Detect, loaded[i])
		}
	}
	if rows, err := pool.Query(ctx, `SELECT id,target,status,backend,created_at FROM scan_jobs`); err == nil {
		for rows.Next() {
			var j ScanJob
			if err := rows.Scan(&j.ID, &j.Target, &j.Status, &j.Backend, &j.CreatedAt); err == nil {
				m.Jobs[j.ID] = j
			}
		}
		rows.Close()
	}
	if rows, err := pool.Query(ctx, `SELECT id,job_id,severity,title,synthetic,created_at FROM findings`); err == nil {
		for rows.Next() {
			var f Finding
			if err := rows.Scan(&f.ID, &f.JobID, &f.Severity, &f.Title, &f.Synthetic, &f.CreatedAt); err == nil {
				m.Findings = append(m.Findings, f)
			}
		}
		rows.Close()
	}
	if rows, err := pool.Query(ctx, `SELECT id,rule_id,asset_id,status,owner,created_at FROM incidents`); err == nil {
		for rows.Next() {
			var x Incident
			if err := rows.Scan(&x.ID, &x.RuleID, &x.AssetID, &x.Status, &x.Owner, &x.CreatedAt); err == nil {
				m.Incid[x.ID] = x
			}
		}
		rows.Close()
	}
	if rows, err := pool.Query(ctx, `SELECT id,name,hash,prefix,scopes,role,revoked,created_at FROM api_keys`); err == nil {
		for rows.Next() {
			var k APIKey
			var scopes []string
			if err := rows.Scan(&k.ID, &k.Name, &k.Hash, &k.Prefix, &scopes, &k.Role, &k.Revoked, &k.CreatedAt); err == nil {
				k.Scopes = scopes
				m.Keys[k.ID] = k
			}
		}
		rows.Close()
	}
	return nil
}

func BestEffortSync(m *Memory, databaseURL string) {
	if databaseURL == "" {
		return
	}
	go func() {
		if err := SyncToPostgres(m, databaseURL); err != nil {
			log.Printf("pg sync: %v", err)
		}
	}()
}

func vals(m map[string]Asset) []Asset {
	out := make([]Asset, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func valsE(m map[string]Enrollment) []Enrollment {
	out := make([]Enrollment, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func valsS(m map[string]Source) []Source {
	out := make([]Source, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func valsR(m map[string]Rule) []Rule {
	out := make([]Rule, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func valsJ(m map[string]ScanJob) []ScanJob {
	out := make([]ScanJob, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func valsI(m map[string]Incident) []Incident {
	out := make([]Incident, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

func valsK(m map[string]APIKey) []APIKey {
	out := make([]APIKey, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}
