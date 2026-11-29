package main

import (
	"log"
	"net/http"

	"sentinel/api/internal/config"
	"sentinel/api/internal/httpapi"
	"sentinel/api/internal/store"
)

func main() {
	cfg := config.FromEnv()
	s := &httpapi.Server{Cfg: cfg, Store: store.NewMemory()}
	log.Printf("sentinel listening on %s (anon=%v db=%v)", cfg.Addr, cfg.AllowAnon, cfg.DatabaseURL != "")
	if err := http.ListenAndServe(cfg.Addr, s.Routes()); err != nil {
		log.Fatal(err)
	}
}
