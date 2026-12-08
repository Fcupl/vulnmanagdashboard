# Kebijakan Keamanan (Security Policy)

## Arsitektur Keamanan Berlapis

Aplikasi **Vulnerability Management Dashboard** ini dirancang khusus untuk di-host pada **GitHub Pages** menggunakan pendekatan *Defense-in-Depth* (pertahanan berlapis) sesuai standar OWASP ASVS, CIS GitHub Benchmark, dan OpenSSF Best Practices:

1. **Strict Content Security Policy (CSP Level 3)**
   - Mengunci `default-src 'none'`, `script-src 'self'`, `style-src 'self'`, `font-src 'self'`, `img-src 'self' data:`, `connect-src 'self'`, `base-uri 'none'`, `form-action 'none'`, dan `object-src 'none'`.
   - Tidak mengizinkan `unsafe-inline` maupun `unsafe-eval`.
2. **Zero Third-Party Runtime Dependency (Supply-Chain Hardening)**
   - Tidak memuat pustaka JavaScript, CSS, maupun font dari CDN eksternal. Seluruh aset (termasuk variable font WOFF2 berlisensi OFL) disajikan secara *self-hosted* dari origin yang sama (`'self'`).
3. **Zero-XSS Safe DOM & SVG Rendering**
   - Seluruh elemen tabel, modal, dan grafik SVG dibangun menggunakan `document.createElement`, `document.createElementNS`, dan `.textContent`.
   - Penggunaan `.innerHTML`, `.outerHTML`, `insertAdjacentHTML`, `document.write`, `eval()`, serta inline event attributes diblokir melalui pemeriksaan SAST otomatis (`scripts/security-audit.mjs`).
4. **Mitigasi OWASP CSV Formula Injection (CWE-1236)**
   - Setiap sel CSV yang diekspor dinetralisasi apabila diawali karakter eksekusi formula (`=`, `+`, `-`, `@`, `TAB`, `CR`).
5. **Proteksi Prototype Pollution & Validasi Skema Input**
   - Parser JSON dan CSV menyaring properti `__proto__`, `constructor`, dan `prototype`, membatasi ukuran berkas maksimal 2 MB, serta memvalidasi format CVE, rentang CVSS (0.1–10.0), EPSS (0.00–1.00), dan validitas tanggal kalender.
6. **Integritas Kriptografis Web Crypto API (SHA-256)**
   - Sidik jari integritas dataset dihitung secara langsung menggunakan `crypto.subtle.digest('SHA-256', ...)` dan disertakan dalam setiap paket ekspor Audit JSON.
7. **Hardening Pipeline CI/CD GitHub Actions**
   - Izin `GITHUB_TOKEN` dibatasi seminimal mungkin (`permissions: contents: read` di tingkat workflow).
   - Seluruh GitHub Actions dipin menggunakan **40-karakter commit SHA** penuh dan `persist-credentials: false`.
   - Artefak publik GitHub Pages (`_site/`) hanya menyertakan berkas web statis yang diperlukan.

## Peringatan Klasifikasi Data pada GitHub Pages Publik

Apabila repositori di-host pada GitHub Pages publik:
- **Jangan pernah** menyimpan data kerentanan produksi yang bersifat rahasia, alamat IP internal sensitif, atau kredensial ke dalam kode sumber repositori publik.
- Fitur **Tambah Temuan** dan **Impor Data (.json / .csv)** memproses seluruh berkas **100% secara lokal di memori/peramban pengguna** (`localStorage` ruang kerja lokal) tanpa pernah mengirim data ke server mana pun. Gunakan tombol **Postur AppSec -> Reset & Hapus Storage Lokal** setelah sesi analisis selesai pada perangkat bersama.

## Pelaporan Kerentanan (Responsible Disclosure)

Jika Anda menemukan celah keamanan pada proyek ini:
1. **Jangan** membuat GitHub Issue publik yang memuat detail eksploitasi aktif.
2. Gunakan fitur **GitHub Private Vulnerability Reporting** (*Security -> Report a vulnerability*) pada repositori `Fcupl/vulnmanagdashboard`.
3. Sertakan langkah reproduksi, dampak keamanan, dan rekomendasi mitigasi. Tim pengelola menargetkan respons triase awal dalam **72 jam**.
