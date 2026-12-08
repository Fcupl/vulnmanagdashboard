# Vulnerability Management Dashboard (Kuartalan)

Aplikasi web statis **Vulnerability Management Dashboard** untuk pemantauan postur risiko kerentanan teknologi informasi secara **kuartalan (Q1–Q4 & Rekapitulasi Tahunan)** di **GitHub Pages**, dibangun mengikuti praktik keamanan aplikasi (*AppSec*) dan *DevSecOps* terbaik.

## Fitur Utama

- **Analitik Eksekutif Kuartalan (Q1–Q4 & QoQ Delta)**:
  - Perbandingan otomatis antar-kuartal (*Quarter-over-Quarter*) untuk **Temuan Aktif**, **Tingkat Remediasi (%)**, **Eksposur Kritis & CISA KEV**, **Rata-rata MTTR (hari)**, dan **Tingkat Kepatuhan SLA (%)**.
  - Filter cakupan lintas 5 domain infrastruktur (*Production Cloud*, *Core API & Microservices*, *Container & Kubernetes*, *Identity & Endpoint*, *Data & Storage*).
- **Visualisasi Telemetri SVG Presisi Tinggi (Tanpa Pustaka Pihak Ketiga)**:
  1. **Grafik Tren Kuartalan**: Perbandingan volume temuan baru, penyelesaian remediasi, dan garis tren backlog kumulatif Q1–Q4.
  2. **Distribusi Keparahan & Evaluasi SLA**: Pemantauan MTTR aktual terhadap standar SLA korporat (`Critical <= 7 hari`, `High <= 15 hari`, `Medium <= 30 hari`, `Low <= 90 hari`).
  3. **Matriks Prioritas Risiko (CVSS v3.1 vs FIRST EPSS)**: Pemetaan kuadran ancaman nyata (`P1: Remediasi Segera` untuk `CVSS >= 7.0` & `EPSS >= 50%`) disertai penanda eksploitasi aktif **CISA KEV**.
  4. **Eksposur Domain Aset & Top CWE**: Analisis kepadatan kerentanan per domain aset dan akar kelemahan CWE teratas.
- **Register Kerentanan Interaktif & Ruang Kerja Lokal**:
  - Pencarian cepat, pemfilteran multi-dimensi (Keparahan, Status, CISA KEV, Overdue SLA, Kuadran P1), pengurutan kolom, dan paginasi.
  - Panel rincian teknis (*Slide-over Detail Drawer*) dengan tautan referensi NVD/GitHub Advisory tervalidasi HTTPS serta pembaruan status remediasi secara langsung.
  - Formulir registrasi temuan baru dan **Impor Data (`.json` / `.csv`)** yang divalidasi penuh di sisi klien (100% lokal di peramban).
  - **Ekspor CSV Terproteksi** (mitigasi *OWASP Formula Injection*), **Paket Audit JSON + Checksum SHA-256**, serta mode **Cetak / PDF Laporan Eksekutif**.
  - Dukungan tema **Light Executive Slate** dan **Dark Carbon Tactical**.

## Praktik Keamanan Terbaik yang Diterapkan

| Lapisan Kontrol | Implementasi Teknis |
| :--- | :--- |
| **Content Security Policy (CSP)** | `default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'` — **Tanpa** `unsafe-inline` dan **Tanpa** `unsafe-eval`. |
| **Zero Supply-Chain / CDN Risk** | 0 dependensi runtime pihak ketiga & 0 CDN eksternal. Seluruh kode dan font variabel WOFF2 (*Plus Jakarta Sans* & *JetBrains Mono*) di-host mandiri (*self-hosted*). |
| **Pencegahan DOM XSS** | Seluruh manipulasi UI & grafik menggunakan `createElement`, `createElementNS`, dan `textContent`. Penggunaan `innerHTML`, `document.write`, `eval`, serta atribut inline `on*=` / `style=` diblokir oleh gate SAST. |
| **Mitigasi CSV Injection (CWE-1236)** | Menetralisasi awalan formula berbahaya (`=`, `+`, `-`, `@`, `\t`, `\r`) saat mengekspor laporan CSV. |
| **Anti-Prototype Pollution & Validasi Skema** | Menyaring `__proto__`, `constructor`, dan `prototype` saat memproses JSON/CSV, membatasi ukuran berkas `<= 2 MB`, serta memvalidasi format CVE, rentang skor CVSS/EPSS, dan tanggal kalender. |
| **Integritas Kriptografis (Web Crypto)** | Menghitung digest `SHA-256` (`crypto.subtle.digest`) secara real-time atas dataset aktif dan menyematkan checksum pada ekspor Audit JSON. |
| **Privasi & Referrer Leakage** | `Referrer-Policy: no-referrer`, `rel="noopener noreferrer"` pada seluruh tautan eksternal HTTPS ter-allowlist, dan tombol penghapusan instan storage lokal. |
| **Hardening CI/CD & GitHub Pages** | Semua GitHub Actions dipin dengan **40-karakter commit SHA**, `persist-credentials: false`, `permissions: contents: read` minimum, pemindaian CodeQL otomatis, serta *pre-deploy security gate* (`scripts/security-audit.mjs`). |

## Struktur Repositori

```text
.
├── index.html                        # Aplikasi utama dengan Strict CSP & landmark aksesibel
├── 404.html                          # Halaman 404 terproteksi CSP untuk GitHub Pages
├── .nojekyll                         # Menonaktifkan pemrosesan Jekyll di GitHub Pages
├── robots.txt                        # Pembatasan pengindeksan crawler secara default
├── SECURITY.md                       # Kebijakan keamanan & pengungkapan kerentanan
├── assets/
│   ├── favicon.svg                   # Ikon vektor aplikasi
│   └── fonts/                        # Self-hosted WOFF2 variable fonts + lisensi OFL
├── css/
│   └── index.css                     # Sistem desain CSS murni (Light/Dark + @media print)
├── js/
│   ├── security.js                   # Inti AppSec: Safe DOM/SVG, validator skema, CSV guard, SHA-256
│   ├── data.js                       # Dataset baseline FY 2026 (Q1–Q4) & mesin analitik SLA/MTTR
│   ├── charts.js                     # Mesin visualisasi grafik SVG murni
│   └── app.js                        # Pengendali state UI, filter, modal, impor & ekspor
├── scripts/
│   └── security-audit.mjs            # Pengujian SAST otomatis & unit test kontrol keamanan
└── .github/
    ├── dependabot.yml                # Pembaruan keamanan mingguan otomatis untuk GitHub Actions
    └── workflows/
        ├── deploy-pages.yml          # Pipeline deployment GitHub Pages terproteksi
        └── security-scan.yml         # Pemindaian berkelanjutan CodeQL & AppSec gate
```

## Menjalankan & Memverifikasi Secara Lokal

1. **Jalankan Audit Keamanan & Unit Test AppSec** (memerlukan Node.js >= 20):
   ```bash
   node scripts/security-audit.mjs
   ```
2. **Jalankan Server Statis Lokal**:
   ```bash
   python3 -m http.server 8080
   ```
   Lalu buka `http://localhost:8080` di peramban.

## Konfigurasi Deployment GitHub Pages

Repositori ini telah dilengkapi workflow otomatis `.github/workflows/deploy-pages.yml`:
1. Buka **Settings -> Pages** pada repositori GitHub `Fcupl/vulnmanagdashboard`.
2. Pada bagian **Build and deployment -> Source**, pilih **GitHub Actions** (atau *Deploy from a branch* `main` / `/(root)`).
3. Setiap *push* ke branch `main` akan menjalankan `scripts/security-audit.mjs` terlebih dahulu sebelum memublikasikan bundel statis yang telah terverifikasi ke `https://fcupl.github.io/vulnmanagdashboard/`.
