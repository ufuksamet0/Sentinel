# 03-Sentinel — eksik ve doğrulama envanteri

Bu kayıt uygulama sırasında güncellenir. Aşağıdaki metin eşleşmeleri tek başına hata kanıtı değildir; test veya demo profilinde bilinçli kullanılan örnekler de bulunabilir.

## İncelenen ürün eksikleri

- [ ] Gerçek Trivy/Gitleaks yürütme
- [ ] Kayıtlı varlık ve yetkili dosya kökü sınırı
- [ ] Gerçek AI analisti ve kaynak doğrulaması
- [ ] Kalıcılık
- [ ] Gerçek müdahale adaptörü ve geri alma doğrulaması

## Kaynakta incelenecek işaretler

- `scripts/bench_precision.py:2` — `"""Precision/recall vs labeled synthetic fixture (fixtures/labeled.jsonl).`
- `scripts/bench_precision.py:3` — `Rules: {Image contains mimikatz} + {EventID == 4688}. Honest synthetic eval."""`
- `scripts/bench_precision.py:62` — `"note": "synthetic fixture; case-sensitive contains misses (MIMIKATZ variants), substring FP (notmimikatz-tool) — real engine behavior, not tuned away"}`
- `services/api/internal/scan/scan.go:8` — `// Adapters probe real binaries; absent → synthetic fixture findings (labeled, never as real).`
- `services/api/internal/scan/scan.go:26` — `// [severity, title, detail] — clearly synthetic demo fixture.`
- `services/api/internal/scan/scan.go:28` — `{"medium", "demo: outdated base image", "fixture: target " + target + " pins a synthetic old digest"},`
- `services/api/internal/scan/scan.go:29` — `{"low", "demo: verbose error page", "fixture: stack traces enabled in synthetic config"},`
- `services/api/internal/scan/scan.go:30` — `{"info", "demo: SBOM recorded", "fixture SBOM for " + target + " (synthetic, 3 packages)"},`
- `services/api/internal/httpapi/server.go:119` — `// CORS for local demo UI (same-host dev). Production must restrict origins.`
- `services/api/internal/httpapi/server.go:756` — `backend = "synthetic-fixture"`
- `services/api/internal/httpapi/server.go:759` — `if backend == "synthetic-fixture" {`
- `services/api/internal/httpapi/server.go:774` — `s.Store.Findings = append(s.Store.Findings, store.Finding{ID: store.NewID("fnd"), JobID: job.ID, Severity: f.Severity, Title: f.Title, Synthetic: backend == "sy`
- `services/api/internal/httpapi/server_test.go:121` — `// scans: unenrolled rejected, enrolled ok (synthetic backend)`
- `services/api/internal/httpapi/server_test.go:134` — `if !strings.Contains(frr.Body.String(), "synthetic") {`
- `services/api/internal/httpapi/server_test.go:135` — `t.Fatal("findings should be labeled synthetic")`
- `services/api/internal/store/memory.go:78` — `Synthetic bool      'json:"synthetic"'`
- `services/api/internal/store/persist.go:77` — `if _, err := pool.Exec(ctx, 'INSERT INTO findings(id,job_id,severity,title,synthetic,created_at) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT (id) DO NOTHING', f.ID, f`
- `services/api/internal/store/persist.go:198` — `if rows, err := pool.Query(ctx, 'SELECT id,job_id,severity,title,synthetic,created_at FROM findings'); err == nil {`
- `services/api/internal/store/persist.go:201` — `if err := rows.Scan(&f.ID, &f.JobID, &f.Severity, &f.Title, &f.Synthetic, &f.CreatedAt); err == nil {`
