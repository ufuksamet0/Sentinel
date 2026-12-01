package main

import (
	"log"
	"net/http"
	"os"
	"sentinel/api/internal/durable"

	"sentinel/api/internal/config"
	"sentinel/api/internal/events"
	"sentinel/api/internal/httpapi"
	"sentinel/api/internal/osearch"
	"sentinel/api/internal/store"
)

// role column added post-001; ensure on boot when PG configured.

func main() {
	cfg := config.FromEnv()
	mem := store.NewMemory()
	if cfg.DatabaseURL != "" {
		if err := store.LoadFromPostgres(mem, cfg.DatabaseURL); err != nil {
			log.Fatalf("pg load failed: %v", err)
		} else {
			log.Printf("pg load ok")
		}
	}
	var osc *osearch.Client
	if cfg.OSURL != "" {
		osc = osearch.New(cfg.OSURL)
		if err := osc.EnsureIndex(); err != nil {
			log.Printf("opensearch ensure (non-fatal): %v", err)
		}
	}
	s := &httpapi.Server{Cfg: cfg, Store: mem, Events: &events.Bus{URL: cfg.NATSURL}, OS: osc}
	log.Printf("sentinel listening on %s (anon=%v db=%v nats=%v)", cfg.Addr, cfg.AllowAnon, cfg.DatabaseURL != "", cfg.NATSURL != "")
	handler := s.Routes()
	if path := os.Getenv("STATE_PATH"); path != "" {
		fields := durable.Fields("store", s.Store)
		disk, err := durable.Open(path, fields)
		if err != nil {
			log.Fatal(err)
		}

		handler = disk.Handler(handler)
	}
	if err := http.ListenAndServe(cfg.Addr, handler); err != nil {
		log.Fatal(err)
	}
}
