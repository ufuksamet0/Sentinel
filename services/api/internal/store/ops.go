package store

// Atomic helpers.

func (m *Memory) Audit(s string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.AuditTrail = append(m.AuditTrail, s)
}

// TryIngest dedups by source|event_id. Returns true if new.
func (m *Memory) TryIngest(key string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Seen[key] {
		return false
	}
	m.Seen[key] = true
	return true
}

func (m *Memory) AddEvent(e Event) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Events = append(m.Events, e)
	if len(m.Events) > 10000 {
		m.Events = m.Events[len(m.Events)-10000:]
	}
}

func (m *Memory) AddDetection(d Detection) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Detect = append(m.Detect, d)
}
