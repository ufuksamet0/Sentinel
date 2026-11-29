package events

import (
	"encoding/json"
	"log"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
)

// Best-effort NATS bus (core, JetStream-preferred). Never fatal.

type Bus struct {
	URL string
	mu  sync.Mutex
	nc  *nats.Conn
}

func (b *Bus) Publish(subject string, v any) {
	if b.URL == "" {
		return
	}
	go func() {
		b.mu.Lock()
		nc := b.nc
		if nc == nil || nc.IsClosed() {
			var err error
			nc, err = nats.Connect(b.URL, nats.Timeout(2*time.Second), nats.MaxReconnects(1))
			if err != nil {
				log.Printf("nats connect: %v", err)
				b.mu.Unlock()
				return
			}
			b.nc = nc
		}
		b.mu.Unlock()
		data, _ := json.Marshal(v)
		func() {
			defer func() { _ = recover() }()
			js, err := nc.JetStream(nats.PublishAsyncMaxPending(8))
			if err != nil {
				_ = nc.Publish(subject, data)
				return
			}
			_, _ = js.AddStream(&nats.StreamConfig{Name: "sentinel", Subjects: []string{"sentinel.>"}})
			if _, err := js.Publish(subject, data); err != nil {
				_ = nc.Publish(subject, data)
			}
		}()
	}()
}
