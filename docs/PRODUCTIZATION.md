# Ürün durumu

Varlık/log kaydı, kurallar, gerçek Trivy/Gitleaks, kanıt kimlikleri doğrulanan AI analizi, onaylı container pause/resume.

## Mimari

Go API, Next.js ve atomik state. Müdahale yalnız matching sentinel.asset etiketli kayıtlara uygulanır.

## Kabul senaryosu

Assets → Rules → Events → Incidents; kontrollü dosya taraması ve pause/resume geri alma.

## Açık doğrulamalar

Gerçek scanner/container uçtan uca kanıtları tamamlanıyor. Pause süreç durdurmadır; ağ izolasyonu adaptörü uygulanmış sayılmaz.

CI tanımı `.github/workflows/verify.yml` içindedir; tanım eklenmesi başarılı CI çalışması anlamına gelmez.
