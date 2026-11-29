package main

import (
	"log"
	"net/http"

	"sentinel/api/internal/config"
	"sentinel/api/internal/httpapi"
	"sentinel/api/internal/store"
)

// role column added post-001; ensure on boot when PG configured.


func main() {
	cfg := config.FromEnv()
	mem := store.NewMemory()
	if cfg.DatabaseURL != "" {
		if err := store.LoadFromPostgres(mem, cfg.DatabaseURL); err != nil {
			log.Printf("pg load (non-fatal): %v", err)
		} else {
			log.Printf("pg load ok")
		}
	}
	s := &httpapi.Server{Cfg: cfg, Store: mem}
	log.Printf("sentinel listening on %s (anon=%v db=%v)", cfg.Addr, cfg.AllowAnon, cfg.DatabaseURL != "")
	if err := http.ListenAndServe(cfg.Addr, s.Routes()); err != nil {
		log.Fatal(err)
	}
}
