# NexCore SecScan — Automated Vulnerability Scanner & DevSecOps Engine

**NexCore SecScan** adalah mesin pemindai keamanan otomatis (SAST, Dependency CVE Audit, Non-Destructive Web Posture DAST, dan JWT Cryptographic Auditor) yang dibangun dengan **Go (Golang)** sebagai *single binary* dengan **Web Console UI tersemat (`go:embed`)**, **REST API**, ekspor **SARIF v2.1.0 / JSON / Markdown**, serta **HMAC-SHA256 Webhook Bridge** untuk terintegrasi langsung ke **[Cirebon-CyberGov](https://github.com/ayuryntii/Cirebon-CyberGov)** dan **[NexCore-SOC-Intelligence](https://github.com/ayuryntii/NexCore-SOC-Intelligence)**.

## Fitur Utama

1. **Concurrent SAST & Secret Scanner (`internal/scanner/sast.go`)**
   - Worker pool berbasis Goroutine untuk memindai repo PHP/Laravel, TypeScript/JS/NestJS, Python, Go, dan konfigurasi `.env`.
   - Mendeteksi *SQL Injection sinks* (`DB::raw`, `DB::select` interpolasi), *XSS sinks* (`{!! !!}`, `dangerouslySetInnerHTML`, `innerHTML`), *Command/Code Execution* (`eval`, `shell_exec`, `os.system`), *Weak Crypto* (`MD5`/`SHA1`), *Insecure JWT configs*, `APP_DEBUG=true`, serta *exposed secrets* (AWS Key, GitHub Token, Private Key PEM, `.env`).
2. **Dependency & CVE Auditor (`internal/scanner/deps.go`)**
   - Mem-parsing `composer.json`, `composer.lock`, `package.json`, `go.mod`, dan `requirements.txt`.
   - Mencocokkan versi terhadap database CVE tertanam + opsi `--online-cve` untuk kueri langsung ke **OSV.dev API**.
3. **Non-Destructive Web Posture DAST (`internal/scanner/dast.go`)**
   - Audit HTTP Security Headers (`HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`).
   - Audit keamanan Cookie (`HttpOnly`, `Secure`, `SameSite`), CORS Origin Reflection + Credentials, TLS version & masa berlaku sertifikat, banner disclosure, serta pengecekan file sensitif terekspos (`/.env`, `/.git/HEAD`, `/phpinfo.php`).
4. **JWT Security Auditor (`internal/scanner/jwt.go`)**
   - Mendeteksi `alg: none`, klaim `exp` hilang/kedaluwarsa, data sensitif di payload, dan HS256 *weak dictionary secret*.
5. **SARIF v2.1.0, JSON & CI/CD Quality Gate (`internal/report/exporter.go`)**
   - Menghasilkan laporan standar **SARIF 2.1.0** yang kompatibel dengan GitHub Code Scanning dan mendukung `--fail-on high|critical` untuk memblokir pipeline CI/CD.
6. **Cirebon-CyberGov & NexCore-SOC Webhook Integration (`internal/webhook/client.go`)**
   - Mengirim hasil temuan bertanda tangan `X-NexCore-Signature: sha256=...` ke endpoint Laravel/API eksternal.

## Cara Menjalankan (Siap Pakai)

### 1. Jalankan Web Console & REST API
```bash
go run ./cmd/nexcore-secscan serve --addr :8080
```
Atau build menjadi *single binary*:
```bash
go build -o nexcore-secscan ./cmd/nexcore-secscan
./nexcore-secscan serve --addr :8080
```
Buka `http://localhost:8080` di browser dan klik **Run Instant Demo Audit** untuk langsung menguji scanning pada `demo-target/` serta melihat simulasi webhook yang dikirim ke receiver `Cirebon-CyberGov`.

### 2. Jalankan via CLI (CI/CD Mode)
```bash
# Scan source code repo & ekspor ke SARIF
nexcore-secscan scan --project "Cirebon-CyberGov" --repo ./demo-target --format sarif --out report.sarif

# Scan dengan Quality Gate CI/CD + kirim ke webhook Cirebon-CyberGov
nexcore-secscan scan --repo ./demo-target --fail-on high --webhook http://localhost:8000/api/webhooks/secscan --webhook-type cirebon-cybergov --webhook-secret mysecret

# Audit Web Posture (hanya pada target yang Anda miliki / berizin)
nexcore-secscan scan --url http://localhost:8000

# Audit Token JWT
nexcore-secscan jwt --token "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
```

## Contoh Endpoint Penerima di Cirebon-CyberGov (Laravel)

Tambahkan route di `routes/api.php` pada repo **Cirebon-CyberGov** untuk menerima hasil scan otomatis:

```php
Route::post('/webhooks/secscan', function (Illuminate\Http\Request $request) {
    $signature = $request->header('X-NexCore-Signature');
    $expected = 'sha256=' . hash_hmac('sha256', $request->getContent(), config('services.secscan.secret'));

    if (!hash_equals($expected, (string) $signature)) {
        return response()->json(['error' => 'Invalid signature'], 401);
    }

    // Simpan $request->input('vulnerabilities') ke tabel vulnerability_findings
    return response()->json(['status' => 'ingested', 'scan_id' => $request->input('scan_id')], 202);
});
```
