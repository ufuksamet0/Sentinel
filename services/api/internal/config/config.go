package config

import (
	"os"
	"strconv"
)

type Config struct {
	Addr        string
	DatabaseURL string
	AllowAnon   bool
	NATSURL     string
	OSURL       string
	AdminToken  string
	WindowSize  int
	RateLimitRPM int
}

func FromEnv() Config {
	return Config{
		Addr:        envOr("ADDR", ":8090"),
		DatabaseURL: os.Getenv("DATABASE_URL"),
		AllowAnon:   envOr("ALLOW_ANON", "false") == "true",
		NATSURL:     os.Getenv("NATS_URL"),
		OSURL:       os.Getenv("OPENSEARCH_URL"),
		AdminToken:  os.Getenv("ADMIN_TOKEN"),
		WindowSize:  envInt("WINDOW_SIZE", 1000),
		RateLimitRPM: envInt("RATE_LIMIT_RPM", 300),
	}
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func envInt(k string, d int) int {
	if v := os.Getenv(k); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return d
}
