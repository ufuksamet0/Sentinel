package httpapi

import (
	"bytes"
	"net/http/httptest"
	"testing"

	"sentinel/api/internal/config"
	"sentinel/api/internal/store"
)

func TestGuardrails(t *testing.T) {
	s := &Server{Cfg: config.Config{AllowAnon: true, RateLimitRPM: 2}, Store: store.NewMemory()}
	// headers present
	r := httptest.NewRequest("GET", "/healthz", nil)
	w := httptest.NewRecorder()
	s.Routes().ServeHTTP(w, r)
	for _, h := range []string{"X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Content-Security-Policy", "Permissions-Policy", "X-Request-ID"} {
		if w.Header().Get(h) == "" {
			t.Fatalf("missing header %s", h)
		}
	}
	// rate limit: burst 40 + 2rpm... force small by direct bucket? use low rpm server
	s2 := &Server{Cfg: config.Config{AllowAnon: true, RateLimitRPM: 1}, Store: store.NewMemory()}
	seen429 := false
	for i := 0; i < 50; i++ {
		r := httptest.NewRequest("GET", "/healthz", nil)
		r.RemoteAddr = "9.9.9.9:1"
		w := httptest.NewRecorder()
		s2.Routes().ServeHTTP(w, r)
		if w.Code == 429 {
			seen429 = true
			if w.Header().Get("Retry-After") == "" {
				t.Fatal("missing Retry-After")
			}
			break
		}
	}
	if !seen429 {
		t.Fatal("expected 429")
	}
	// body cap
	big := bytes.Repeat([]byte("x"), 6<<20)
	rq := httptest.NewRequest("POST", "/rules", bytes.NewReader(big))
	rq.Header.Set("Content-Type", "application/json")
	rp := httptest.NewRecorder()
	s.Routes().ServeHTTP(rp, rq)
	if rp.Code != 413 {
		t.Fatalf("expected 413, got %d", rp.Code)
	}
}
