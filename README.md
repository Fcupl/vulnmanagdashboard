# Vulnerability Management Dashboard (Matriks Laporan VA Kuartalan)

Aplikasi web statis **Vulnerability Management Dashboard** untuk pemantauan matriks laporan *Vulnerability Assessment (VA)* secara **kuartalan (`Q1`–`Q4` & Rekapitulasi Tahunan)** di **GitHub Pages**, mengikuti struktur tabel laporan VA standar enterprise dan praktik keamanan aplikasi (*AppSec* & *DevSecOps*) terbaik.

## Struktur Kolom Matriks VA (100% Kompatibel dengan Excel)

Tabel utama mendukung *2-row grouped header* yang selaras langsung dengan lembar kerja pelacakan VA Excel:

| Kolom | Deskripsi |
| :--- | :--- |
| **No** | Nomor urut baris laporan & penanda periode kuartal (`Q1`–`Q4`). |
| **Status** | Status remediasi (`Open`, `On Progress`, `Closed`, `Risk Accepted`) beserta evaluasi *countdown* / *overdue* SLA otomatis. |
| **Services / Product** | Lini layanan atau produk (mis. *Payment Gateway*, *Core Settlement & Ledger*, *Merchant Portal & API*, *Identity & SSO*, *Cloud CDE & Kubernetes*). |
| **Asset Name** | Nama sistem / segmen aset yang diuji (mis. *CDE Reporting / PG Cloud CDE*) beserta tanggal laporan VA. |
| **IP Address / URL** | Daftar alamat IP / CIDR / Port atau URL endpoint terdampak (dirender sebagai *chip* teks non-eksekusi yang aman + fitur salin & mode samarkan layar). |
| **Vulnerability (`Critical` \| `High` \| `Medium`)** | Sub-kolom terkelompok (*merged header*) berisi jumlah temuan per tingkat keparahan. |
| **Link Report** | Nama dokumen laporan VA PDF disertai tautan dokumen `https://` tervalidasi (`rel="noopener noreferrer"`). |
| **Vulnerability (Rincian Temuan)** | Daftar butir temuan multiline per aset beserta jumlah instansinya, mis. `ADNS Blind SSRF (1)`, `Check for SRI support (3)`, `Missing SameSite / Secure Cookie (3)`, `Missing COEP/COOP/CORP header (1)`. |
| **Action Plan** | Rencana tindakan mitigasi teknis dan jadwal *re-test*. |
| **Doc Tambahan** | Referensi tiket (Jira), Berita Acara Remediasi (`BA-REM`), atau dokumen pengecualian risiko. |
| **Email_PIC** | Alamat email tim penanggung jawab (*Person in Charge*) dengan dukungan *redaction/masking* saat presentasi. |

## Fitur Unggulan & Keamanan Data

- **Copy-Paste Langsung dari Excel (`Impor / Paste Excel`)**:
  - Blok baris langsung dari Microsoft Excel / Google Sheets (`Ctrl+C`)—termasuk header 2-baris *merged* dan sel multiline `Alt+Enter`—lalu tempel (`Ctrl+V`) ke modal impor.
  - Seluruh data nyata Anda diproses dan disimpan **100% lokal di memori/peramban (`localStorage`)** tanpa pernah dikirim ke server atau diunggah ke repositori GitHub publik.
- **Mode Privasi Presentasi (`Samarkan IP/URL`)**:
  - Satu klik untuk menyamarkan oktet `IP Address`, `URL Endpoint`, nama berkas laporan, dan `Email_PIC` saat melakukan *screen-sharing* pada rapat tinjauan kuartalan.
- **Praktik Keamanan Aplikasi & CI/CD Berlapis**:
  - **Strict CSP Level 3 (`'self'`)**: Tanpa `unsafe-inline`, tanpa `unsafe-eval`, dan **0 CDN pihak ketiga** (font variabel WOFF2 *Plus Jakarta Sans* & *JetBrains Mono* di-*self-host*).
  - **Zero-XSS Safe DOM/SVG Engine**: Seluruh tabel dan grafik SVG dibangun murni melalui `createElement`, `createElementNS`, dan `textContent`.
  - **Mitigasi OWASP CSV Formula Injection (CWE-1236)**: Menetralisasi awalan sel seperti `-ADNS Blind SSRF (1)`, `=CMD()`, `+SUM()`, atau `@IMPORT` saat mengekspor CSV agar tidak memicu eksekusi formula atau `#NAME?` di Excel.
  - **Sanitasi Baseline Publik (RFC 2606 & RFC 5737)**: Dataset contoh bawaan di repositori publik hanya memakai domain `*.corp.example` dan blok IP dokumentasi (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) sehingga bebas dari kebocoran topologi produksi nyata.
  - **Web Crypto SHA-256 & Hardened GitHub Actions**: Sidik jari integritas dataset `SHA-256` real-time, *pinned 40-char commit SHA* Actions, izin `GITHUB_TOKEN` minimum, pemindaian **CodeQL**, dan gate pra-deploy `node scripts/security-audit.mjs`.

## Verifikasi Lokal

```bash
node scripts/security-audit.mjs
python3 -m http.server 8080
```
