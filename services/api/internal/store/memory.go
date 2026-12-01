package store

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

type Asset struct {
	RuntimeContainer string    `json:"runtime_container,omitempty"`
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	Owner            string    `json:"owner"`
	Revoked          bool      `json:"revoked"`
	CreatedAt        time.Time `json:"created_at"`
}

type Enrollment struct {
	ID        string    `json:"id"`
	AssetID   string    `json:"asset_id"`
	TokenHash string    `json:"-"`
	Prefix    string    `json:"prefix"`
	ExpiresAt time.Time `json:"expires_at"`
	Revoked   bool      `json:"revoked"`
}

type Heartbeat struct {
	AssetID string    `json:"asset_id"`
	At      time.Time `json:"at"`
	Healthy bool      `json:"healthy"`
}

type Source struct {
	ID      string `json:"id"`
	AssetID string `json:"asset_id"`
}

type Event struct {
	ID       string         `json:"id"`
	SourceID string         `json:"source_id"`
	EventID  string         `json:"event_id"`
	TS       time.Time      `json:"ts"`
	Data     map[string]any `json:"data"`
}

type Rule struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Level     string         `json:"level"`
	Selection map[string]any `json:"selection"`
	Version   int            `json:"version"`
	Enabled   bool           `json:"enabled"`
	CreatedAt time.Time      `json:"created_at"`
}

type RuleVersion struct {
	RuleID    string         `json:"rule_id"`
	Version   int            `json:"version"`
	Selection map[string]any `json:"selection"`
	CreatedAt time.Time      `json:"created_at"`
}

type Detection struct {
	ID        string    `json:"id"`
	RuleID    string    `json:"rule_id"`
	EventID   string    `json:"event_id"`
	AssetID   string    `json:"asset_id"`
	Severity  string    `json:"severity"`
	Evidence  string    `json:"evidence"`
	CreatedAt time.Time `json:"created_at"`
}

type Finding struct {
	ID        string    `json:"id"`
	JobID     string    `json:"job_id"`
	Severity  string    `json:"severity"`
	Title     string    `json:"title"`
	Synthetic bool      `json:"synthetic"`
	CreatedAt time.Time `json:"created_at"`
}

type ScanJob struct {
	ID        string    `json:"id"`
	Target    string    `json:"target"`
	Status    string    `json:"status"`
	Backend   string    `json:"backend"`
	CreatedAt time.Time `json:"created_at"`
}

type Incident struct {
	ID        string    `json:"id"`
	RuleID    string    `json:"rule_id"`
	AssetID   string    `json:"asset_id"`
	Status    string    `json:"status"` // open|assigned|contained|resolved
	Owner     string    `json:"owner"`
	CreatedAt time.Time `json:"created_at"`
}

type Approval struct {
	ID         string    `json:"id"`
	IncidentID string    `json:"incident_id"`
	Action     string    `json:"action"`
	Approved   bool      `json:"approved"`
	CreatedAt  time.Time `json:"created_at"`
}

type APIKey struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Hash      string    `json:"-"`
	Prefix    string    `json:"prefix"`
	Scopes    []string  `json:"scopes"`
	Role      string    `json:"role"`
	Revoked   bool      `json:"revoked"`
	CreatedAt time.Time `json:"created_at"`
}

type Memory struct {
	mu         sync.Mutex
	Assets     map[string]Asset
	Enroll     map[string]Enrollment
	Beats      map[string]Heartbeat
	Sources    map[string]Source
	Events     []Event
	Seen       map[string]bool // source|event_id dedup
	Dead       int
	Rules      map[string]Rule
	RuleVers   []RuleVersion
	Detect     []Detection
	Findings   []Finding
	Jobs       map[string]ScanJob
	Vuln       map[string]bool
	Incid      map[string]Incident
	Approvals  []Approval
	Keys       map[string]APIKey
	AuditTrail []string
}

func NewMemory() *Memory {
	return &Memory{
		Assets: map[string]Asset{}, Enroll: map[string]Enrollment{},
		Beats: map[string]Heartbeat{}, Sources: map[string]Source{},
		Seen: map[string]bool{}, Rules: map[string]Rule{},
		Jobs: map[string]ScanJob{}, Vuln: map[string]bool{},
		Incid: map[string]Incident{}, Keys: map[string]APIKey{},
	}
}

func NewID(prefix string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}
