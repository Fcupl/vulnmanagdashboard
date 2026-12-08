/**
 * Quarterly Vulnerability Dataset & Telemetry Analytics Engine (FY 2026)
 * All demo assets use sanitized TLP:AMBER synthetic hostnames (no real PII/IPs/secrets).
 */

import {
  ALLOWED_DOMAINS,
  ALLOWED_QUARTERS,
  ALLOWED_SEVERITIES,
  defaultSlaDaysForSeverity,
  validateVulnerabilityRecord
} from './security.js';

export const REFERENCE_DATE_ISO = '2026-12-08';

const RAW_BASELINE_FINDINGS = [
  // ==================== Q1 2026 ====================
  {
    id: 'VULN-2026-0101',
    cve: 'CVE-2025-49844',
    title: 'Remote Code Execution pada Modul Memory Allocator Cache Cluster',
    quarter: 'Q1',
    fiscalYear: 2026,
    cvss: 9.8,
    severity: 'Critical',
    epss: 0.914,
    kev: true,
    cwe: 'CWE-416',
    cweName: 'Use After Free',
    assetDomain: 'Data & Storage',
    assetName: 'redis-session-cluster-prd-01',
    owner: 'Platform Data Ops',
    status: 'remediated',
    discoveredDate: '2026-01-08',
    slaDays: 7,
    remediatedDate: '2026-01-13',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    remediationPlan: 'Upgrade image cluster Redis ke rilis patched 7.4.x dan aktifkan ACL command filtering.'
  },
  {
    id: 'VULN-2026-0102',
    cve: 'CVE-2026-21041',
    title: 'Authentication Bypass pada Endpoint Token Introspection OAuth2',
    quarter: 'Q1',
    fiscalYear: 2026,
    cvss: 9.4,
    severity: 'Critical',
    epss: 0.832,
    kev: true,
    cwe: 'CWE-287',
    cweName: 'Improper Authentication',
    assetDomain: 'Identity & Endpoint',
    assetName: 'sso-idp-gateway.corp.example',
    owner: 'IAM & Zero Trust',
    status: 'remediated',
    discoveredDate: '2026-01-15',
    slaDays: 7,
    remediatedDate: '2026-01-21',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L',
    remediationPlan: 'Terapkan validasi tanda tangan JWT berbasis JWKS ketat dan rotasi signing key.'
  },
  {
    id: 'VULN-2026-0103',
    cve: 'CVE-2026-21308',
    title: 'SQL Injection Parameter Filter Laporan Transaksi Partner API',
    quarter: 'Q1',
    fiscalYear: 2026,
    cvss: 8.6,
    severity: 'High',
    epss: 0.618,
    kev: false,
    cwe: 'CWE-89',
    cweName: 'SQL Injection',
    assetDomain: 'Core API & Microservices',
    assetName: 'partner-settlement-api-v2',
    owner: 'Core Payments Squad',
    status: 'remediated',
    discoveredDate: '2026-01-22',
    slaDays: 15,
    remediatedDate: '2026-02-03',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:L',
    remediationPlan: 'Refaktor query dinamis menjadi parameterized prepared statements serta aturan WAF.'
  },
  {
    id: 'VULN-2026-0104',
    cve: 'CVE-2026-21590',
    title: 'Container Escape via Konfigurasi Privileged Volume Mount Worker',
    quarter: 'Q1',
    fiscalYear: 2026,
    cvss: 8.8,
    severity: 'High',
    epss: 0.542,
    kev: false,
    cwe: 'CWE-269',
    cweName: 'Improper Privilege Management',
    assetDomain: 'Container & Kubernetes',
    assetName: 'eks-prod-worker-pool-ap1',
    owner: 'Cloud Native Infra',
    status: 'remediated',
    discoveredDate: '2026-02-02',
    slaDays: 15,
    remediatedDate: '2026-02-19',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',
    remediationPlan: 'Aktifkan Kubernetes Pod Security Admission restricted profile dan cabut hostPath.'
  },
  {
    id: 'VULN-2026-0105',
    cve: 'CVE-2026-21812',
    title: 'Server-Side Request Forgery (SSRF) pada Webhook Preview Service',
    quarter: 'Q1',
    fiscalYear: 2026,
    cvss: 8.2,
    severity: 'High',
    epss: 0.476,
    kev: false,
    cwe: 'CWE-918',
    cweName: 'Server-Side Request Forgery',
    assetDomain: 'Production Cloud',
    assetName: 'webhook-dispatcher-svc',
    owner: 'Integration Engineering',
    status: 'remediated',
    discoveredDate: '2026-02-10',
    slaDays: 15,
    remediatedDate: '2026-02-23',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N',
    remediationPlan: 'Blokir akses IMDSv1 (wajibkan IMDSv2 hop-limit 1) dan pasang egress proxy allowlist.'
  },
  {
    id: 'VULN-2026-0106',
    cve: 'CVE-2026-22014',
    title: 'Stored XSS pada Komentar Tiket Portal Dukungan Pelanggan',
    quarter: 'Q1',
    fiscalYear: 2026,
    cvss: 6.5,
    severity: 'Medium',
    epss: 0.238,
    kev: false,
    cwe: 'CWE-79',
    cweName: 'Cross-Site Scripting (XSS)',
    assetDomain: 'Core API & Microservices',
    assetName: 'support-portal-web-prd',
    owner: 'Customer Experience',
    status: 'remediated',
    discoveredDate: '2026-02-16',
    slaDays: 30,
    remediatedDate: '2026-03-04',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N',
    remediationPlan: 'Ganti rendering HTML mentah menjadi textContent aman dan terapkan header CSP ketat.'
  },
  {
    id: 'VULN-2026-0107',
    cve: 'CVE-2026-22188',
    title: 'Eksposur Metadata Bucket Storage Akibat Misconfig IAM Role',
    quarter: 'Q1',
    fiscalYear: 2026,
    cvss: 7.5,
    severity: 'High',
    epss: 0.312,
    kev: false,
    cwe: 'CWE-200',
    cweName: 'Information Exposure',
    assetDomain: 'Production Cloud',
    assetName: 's3-artifact-archive-ap-se1',
    owner: 'Cloud Security Ops',
    status: 'remediated',
    discoveredDate: '2026-02-21',
    slaDays: 15,
    remediatedDate: '2026-03-03',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
    remediationPlan: 'Aktifkan Block Public Access di level akun dan batasi resource policy berbasis VPC endpoint.'
  },
  {
    id: 'VULN-2026-0108',
    cve: 'CVE-2026-22310',
    title: 'Cipher Suite TLS 1.1 Legacy Masih Aktif pada Edge Load Balancer Lama',
    quarter: 'Q1',
    fiscalYear: 2026,
    cvss: 5.3,
    severity: 'Medium',
    epss: 0.089,
    kev: false,
    cwe: 'CWE-327',
    cweName: 'Broken or Risky Crypto',
    assetDomain: 'Production Cloud',
    assetName: 'alb-legacy-b2b-ingress',
    owner: 'Network & Edge Sec',
    status: 'risk_accepted',
    discoveredDate: '2026-03-01',
    slaDays: 30,
    remediatedDate: null,
    vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
    remediationPlan: 'Kompensasi isolasi mTLS tunnel khusus mitra legacy hingga decomission akhir FY 2026.'
  },
  {
    id: 'VULN-2026-0109',
    cve: 'CVE-2026-22455',
    title: 'Path Traversal pada Utilitas Ekstraksi Arsip Log Diagnostik',
    quarter: 'Q1',
    fiscalYear: 2026,
    cvss: 6.8,
    severity: 'Medium',
    epss: 0.194,
    kev: false,
    cwe: 'CWE-22',
    cweName: 'Path Traversal',
    assetDomain: 'Container & Kubernetes',
    assetName: 'log-collector-daemonset',
    owner: 'Observability Team',
    status: 'remediated',
    discoveredDate: '2026-03-06',
    slaDays: 30,
    remediatedDate: '2026-03-24',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:N',
    remediationPlan: 'Kanonalisasi path tujuan ekstraksi dan tolak entri symlink atau traversal ../.'
  },
  {
    id: 'VULN-2026-0110',
    cve: 'CVE-2026-22601',
    title: 'Kurangnya Rate Limiting pada Endpoint Verifikasi OTP Sekunder',
    quarter: 'Q1',
    fiscalYear: 2026,
    cvss: 5.9,
    severity: 'Medium',
    epss: 0.165,
    kev: false,
    cwe: 'CWE-307',
    cweName: 'Improper Restriction of Auth Attempts',
    assetDomain: 'Identity & Endpoint',
    assetName: 'mfa-verify-api.corp.example',
    owner: 'IAM & Zero Trust',
    status: 'remediated',
    discoveredDate: '2026-03-12',
    slaDays: 30,
    remediatedDate: '2026-03-27',
    vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N',
    remediationPlan: 'Implementasikan sliding-window token bucket lockout setelah 5 percobaan gagal.'
  },
  {
    id: 'VULN-2026-0111',
    cve: 'CVE-2026-22790',
    title: 'Header Versi Server Terekspos pada Reverse Proxy Internal',
    quarter: 'Q1',
    fiscalYear: 2026,
    cvss: 3.1,
    severity: 'Low',
    epss: 0.024,
    kev: false,
    cwe: 'CWE-200',
    cweName: 'Information Exposure',
    assetDomain: 'Production Cloud',
    assetName: 'nginx-internal-mesh-gw',
    owner: 'Network & Edge Sec',
    status: 'remediated',
    discoveredDate: '2026-03-18',
    slaDays: 90,
    remediatedDate: '2026-04-02',
    vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N',
    remediationPlan: 'Nonaktifkan server_tokens pada konfigurasi dasar image reverse proxy.'
  },

  // ==================== Q2 2026 ====================
  {
    id: 'VULN-2026-0201',
    cve: 'CVE-2026-24105',
    title: 'Deserialization Remote Code Execution pada Message Broker Connector',
    quarter: 'Q2',
    fiscalYear: 2026,
    cvss: 9.8,
    severity: 'Critical',
    epss: 0.942,
    kev: true,
    cwe: 'CWE-502',
    cweName: 'Deserialization of Untrusted Data',
    assetDomain: 'Core API & Microservices',
    assetName: 'kafka-connect-ingest-prd',
    owner: 'Event Streaming Team',
    status: 'remediated',
    discoveredDate: '2026-04-05',
    slaDays: 7,
    remediatedDate: '2026-04-10',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    remediationPlan: 'Batasi class allowlist deserializer dan perbarui pustaka connector ke v3.8.2.'
  },
  {
    id: 'VULN-2026-0202',
    cve: 'CVE-2026-24319',
    title: 'Privilege Escalation Kernel Linux pada Node Container Host',
    quarter: 'Q2',
    fiscalYear: 2026,
    cvss: 9.1,
    severity: 'Critical',
    epss: 0.785,
    kev: true,
    cwe: 'CWE-787',
    cweName: 'Out-of-bounds Write',
    assetDomain: 'Container & Kubernetes',
    assetName: 'k8s-node-ami-ubuntu2404',
    owner: 'Cloud Native Infra',
    status: 'remediated',
    discoveredDate: '2026-04-12',
    slaDays: 7,
    remediatedDate: '2026-04-18',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',
    remediationPlan: 'Rolling cordon-drain node cluster menggunakan golden AMI kernel 6.8-patched.'
  },
  {
    id: 'VULN-2026-0203',
    cve: 'CVE-2026-24680',
    title: 'Broken Object Level Authorization (BOLA) pada Endpoint Unduh Invoice',
    quarter: 'Q2',
    fiscalYear: 2026,
    cvss: 8.1,
    severity: 'High',
    epss: 0.431,
    kev: false,
    cwe: 'CWE-639',
    cweName: 'Authorization Bypass Through User-Controlled Key',
    assetDomain: 'Core API & Microservices',
    assetName: 'billing-document-svc-prd',
    owner: 'Core Payments Squad',
    status: 'remediated',
    discoveredDate: '2026-04-19',
    slaDays: 15,
    remediatedDate: '2026-04-29',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N',
    remediationPlan: 'Wajibkan verifikasi tenant_id pada layer policy middleware sebelum akses objek.'
  },
  {
    id: 'VULN-2026-0204',
    cve: 'CVE-2026-24912',
    title: 'Hardcoded Service Account Token pada Skrip Migrasi Backup Lama',
    quarter: 'Q2',
    fiscalYear: 2026,
    cvss: 7.8,
    severity: 'High',
    epss: 0.295,
    kev: false,
    cwe: 'CWE-798',
    cweName: 'Use of Hard-coded Credentials',
    assetDomain: 'Data & Storage',
    assetName: 'pg-backup-runner-cron',
    owner: 'Platform Data Ops',
    status: 'remediated',
    discoveredDate: '2026-04-26',
    slaDays: 15,
    remediatedDate: '2026-05-06',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',
    remediationPlan: 'Cabut kredensial statis, migrasi ke workload identity OIDC short-lived token.'
  },
  {
    id: 'VULN-2026-0205',
    cve: 'CVE-2026-25104',
    title: 'HTTP Request Smuggling pada Layer Ingress Proxy Multi-Tenant',
    quarter: 'Q2',
    fiscalYear: 2026,
    cvss: 8.6,
    severity: 'High',
    epss: 0.668,
    kev: false,
    cwe: 'CWE-444',
    cweName: 'HTTP Request/Response Smuggling',
    assetDomain: 'Production Cloud',
    assetName: 'envoy-edge-proxy-cluster',
    owner: 'Network & Edge Sec',
    status: 'remediated',
    discoveredDate: '2026-05-04',
    slaDays: 15,
    remediatedDate: '2026-05-15',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N',
    remediationPlan: 'Upgrade Envoy ke rilis keamanan terbaru dan tolak header Transfer-Encoding ambigu.'
  },
  {
    id: 'VULN-2026-0206',
    cve: 'CVE-2026-25390',
    title: 'DOM-Based XSS via Parameter Redirect URI pada Halaman Callback',
    quarter: 'Q2',
    fiscalYear: 2026,
    cvss: 6.1,
    severity: 'Medium',
    epss: 0.215,
    kev: false,
    cwe: 'CWE-79',
    cweName: 'Cross-Site Scripting (XSS)',
    assetDomain: 'Identity & Endpoint',
    assetName: 'auth-web-login.corp.example',
    owner: 'IAM & Zero Trust',
    status: 'remediated',
    discoveredDate: '2026-05-11',
    slaDays: 30,
    remediatedDate: '2026-05-24',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
    remediationPlan: 'Validasi ketat skema URL redirect terhadap daftar origin terdaftar.'
  },
  {
    id: 'VULN-2026-0207',
    cve: 'CVE-2026-25611',
    title: 'PostgreSQL Extension Vulnerability Memungkinkan Baca Memori Session',
    quarter: 'Q2',
    fiscalYear: 2026,
    cvss: 7.2,
    severity: 'High',
    epss: 0.274,
    kev: false,
    cwe: 'CWE-125',
    cweName: 'Out-of-bounds Read',
    assetDomain: 'Data & Storage',
    assetName: 'rds-ledger-primary-prd',
    owner: 'Platform Data Ops',
    status: 'remediated',
    discoveredDate: '2026-05-18',
    slaDays: 15,
    remediatedDate: '2026-06-04',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:N',
    remediationPlan: 'Jadwalkan minor engine upgrade PostgreSQL pada maintenance window terproteksi.'
  },
  {
    id: 'VULN-2026-0208',
    cve: 'CVE-2026-25840',
    title: 'Agen EDR Endpoint Versi Lama Rentan Bypass Local Hook',
    quarter: 'Q2',
    fiscalYear: 2026,
    cvss: 6.7,
    severity: 'Medium',
    epss: 0.184,
    kev: false,
    cwe: 'CWE-284',
    cweName: 'Improper Access Control',
    assetDomain: 'Identity & Endpoint',
    assetName: 'corp-macos-fleet-segment',
    owner: 'Corporate SecOps',
    status: 'remediated',
    discoveredDate: '2026-05-25',
    slaDays: 30,
    remediatedDate: '2026-06-14',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H',
    remediationPlan: 'Push pembaruan sensor MDM otomatis ke seluruh armada endpoint korporat.'
  },
  {
    id: 'VULN-2026-0209',
    cve: 'CVE-2026-26012',
    title: 'Regular Expression Denial of Service (ReDoS) pada Parser Email Input',
    quarter: 'Q2',
    fiscalYear: 2026,
    cvss: 5.3,
    severity: 'Medium',
    epss: 0.112,
    kev: false,
    cwe: 'CWE-1333',
    cweName: 'Inefficient Regular Expression Complexity',
    assetDomain: 'Core API & Microservices',
    assetName: 'user-onboarding-api-prd',
    owner: 'Customer Experience',
    status: 'remediated',
    discoveredDate: '2026-06-02',
    slaDays: 30,
    remediatedDate: '2026-06-18',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L',
    remediationPlan: 'Batas panjang input 254 karakter dan ganti regex backtracking dengan parser linear.'
  },
  {
    id: 'VULN-2026-0210',
    cve: 'CVE-2026-26209',
    title: 'Image Base Container Memuat Pustaka libexpat Belum Terpatch',
    quarter: 'Q2',
    fiscalYear: 2026,
    cvss: 5.5,
    severity: 'Medium',
    epss: 0.095,
    kev: false,
    cwe: 'CWE-400',
    cweName: 'Uncontrolled Resource Consumption',
    assetDomain: 'Container & Kubernetes',
    assetName: 'harbor-registry/base-node22',
    owner: 'DevSecOps Enablement',
    status: 'remediated',
    discoveredDate: '2026-06-09',
    slaDays: 30,
    remediatedDate: '2026-06-21',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H',
    remediationPlan: 'Rebuild distroless golden container image dan aktifkan Trivy admission gate.'
  },
  {
    id: 'VULN-2026-0211',
    cve: 'CVE-2026-26415',
    title: 'Cookie Session Internal Dashboard Tanpa Atribut SameSite=Strict',
    quarter: 'Q2',
    fiscalYear: 2026,
    cvss: 3.7,
    severity: 'Low',
    epss: 0.041,
    kev: false,
    cwe: 'CWE-352',
    cweName: 'Cross-Site Request Forgery (CSRF)',
    assetDomain: 'Core API & Microservices',
    assetName: 'ops-backoffice-console',
    owner: 'Internal Tools Team',
    status: 'open',
    discoveredDate: '2026-06-20',
    slaDays: 90,
    remediatedDate: null,
    vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N',
    remediationPlan: 'Setel flag SameSite=Strict; Secure; HttpOnly pada seluruh cookie sesi.'
  },

  // ==================== Q3 2026 ====================
  {
    id: 'VULN-2026-0301',
    cve: 'CVE-2026-28114',
    title: 'Unauthenticated Command Injection pada Appliance VPN Edge Gateway',
    quarter: 'Q3',
    fiscalYear: 2026,
    cvss: 9.8,
    severity: 'Critical',
    epss: 0.968,
    kev: true,
    cwe: 'CWE-78',
    cweName: 'OS Command Injection',
    assetDomain: 'Production Cloud',
    assetName: 'vpn-concentrator-dc-01',
    owner: 'Network & Edge Sec',
    status: 'remediated',
    discoveredDate: '2026-07-06',
    slaDays: 7,
    remediatedDate: '2026-07-09',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    remediationPlan: 'Hotfix firmware darurat dalam 72 jam, nonaktifkan antarmuka manajemen WAN publik.'
  },
  {
    id: 'VULN-2026-0302',
    cve: 'CVE-2026-28402',
    title: 'XML External Entity (XXE) pada Modul Impor Dokumen ISO-20022',
    quarter: 'Q3',
    fiscalYear: 2026,
    cvss: 9.0,
    severity: 'Critical',
    epss: 0.724,
    kev: false,
    cwe: 'CWE-611',
    cweName: 'Improper Restriction of XXE Ref',
    assetDomain: 'Core API & Microservices',
    assetName: 'swift-xml-settlement-worker',
    owner: 'Core Payments Squad',
    status: 'remediated',
    discoveredDate: '2026-07-14',
    slaDays: 7,
    remediatedDate: '2026-07-20',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:L',
    remediationPlan: 'Matikan fitur DOCTYPE dan external-general-entities pada SAX/DOM XML parser.'
  },
  {
    id: 'VULN-2026-0303',
    cve: 'CVE-2026-28719',
    title: 'RBAC ClusterRole Wildcard Memungkinkan Baca Kubernetes Secrets',
    quarter: 'Q3',
    fiscalYear: 2026,
    cvss: 8.4,
    severity: 'High',
    epss: 0.492,
    kev: false,
    cwe: 'CWE-269',
    cweName: 'Improper Privilege Management',
    assetDomain: 'Container & Kubernetes',
    assetName: 'eks-finops-metrics-agent',
    owner: 'Cloud Native Infra',
    status: 'remediated',
    discoveredDate: '2026-07-22',
    slaDays: 15,
    remediatedDate: '2026-08-01',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N',
    remediationPlan: 'Pecah ClusterRole menjadi Role spesifik namespace dengan izin read-only pods.'
  },
  {
    id: 'VULN-2026-0304',
    cve: 'CVE-2026-28950',
    title: 'Prototype Pollution pada Pustaka Pemroses JSON Konfigurasi',
    quarter: 'Q3',
    fiscalYear: 2026,
    cvss: 7.7,
    severity: 'High',
    epss: 0.388,
    kev: false,
    cwe: 'CWE-1321',
    cweName: 'Improperly Controlled Object Prototype',
    assetDomain: 'Core API & Microservices',
    assetName: 'template-renderer-service',
    owner: 'Integration Engineering',
    status: 'remediated',
    discoveredDate: '2026-08-03',
    slaDays: 15,
    remediatedDate: '2026-08-12',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:H',
    remediationPlan: 'Blokir kunci __proto__, constructor, prototype dan perbarui dependensi.'
  },
  {
    id: 'VULN-2026-0305',
    cve: 'CVE-2026-29108',
    title: 'Snapshot RDS Terenkripsi Dibagikan ke Akun Staging Lama',
    quarter: 'Q3',
    fiscalYear: 2026,
    cvss: 7.5,
    severity: 'High',
    epss: 0.219,
    kev: false,
    cwe: 'CWE-284',
    cweName: 'Improper Access Control',
    assetDomain: 'Data & Storage',
    assetName: 'rds-analytics-snap-policy',
    owner: 'Cloud Security Ops',
    status: 'remediated',
    discoveredDate: '2026-08-10',
    slaDays: 15,
    remediatedDate: '2026-08-19',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',
    remediationPlan: 'Cabut izin KMS cross-account pada staging lama dan pasang SCP pembatas snapshot.'
  },
  {
    id: 'VULN-2026-0306',
    cve: 'CVE-2026-29344',
    title: 'SAML Response Wrapping Bypass pada Konektor Aplikasi SaaS',
    quarter: 'Q3',
    fiscalYear: 2026,
    cvss: 8.3,
    severity: 'High',
    epss: 0.574,
    kev: false,
    cwe: 'CWE-347',
    cweName: 'Improper Verification of Cryptographic Signature',
    assetDomain: 'Identity & Endpoint',
    assetName: 'saml-sp-bridge-hris',
    owner: 'IAM & Zero Trust',
    status: 'remediated',
    discoveredDate: '2026-08-17',
    slaDays: 15,
    remediatedDate: '2026-08-27',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N',
    remediationPlan: 'Validasi skema XSD ketat sebelum evaluasi tanda tangan elemen Assertion SAML.'
  },
  {
    id: 'VULN-2026-0307',
    cve: 'CVE-2026-29601',
    title: 'CSV Formula Injection pada Fitur Ekspor Riwayat Audit Merchant',
    quarter: 'Q3',
    fiscalYear: 2026,
    cvss: 6.3,
    severity: 'Medium',
    epss: 0.246,
    kev: false,
    cwe: 'CWE-1236',
    cweName: 'Improper Neutralization of Formula Elements in CSV',
    assetDomain: 'Core API & Microservices',
    assetName: 'merchant-reporting-svc',
    owner: 'Core Payments Squad',
    status: 'remediated',
    discoveredDate: '2026-08-25',
    slaDays: 30,
    remediatedDate: '2026-09-09',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:H/A:N',
    remediationPlan: 'Netralisasi karakter awal (=, +, -, @, TAB, CR) dengan prefiks tanda kutip tunggal.'
  },
  {
    id: 'VULN-2026-0308',
    cve: 'CVE-2026-29815',
    title: 'Memory Leak DoS pada Sidecar gRPC Telemetry Exporter',
    quarter: 'Q3',
    fiscalYear: 2026,
    cvss: 5.9,
    severity: 'Medium',
    epss: 0.128,
    kev: false,
    cwe: 'CWE-401',
    cweName: 'Missing Release of Memory',
    assetDomain: 'Container & Kubernetes',
    assetName: 'otel-collector-sidecar-v1',
    owner: 'Observability Team',
    status: 'remediated',
    discoveredDate: '2026-09-03',
    slaDays: 30,
    remediatedDate: '2026-09-18',
    vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H',
    remediationPlan: 'Perbarui binary OpenTelemetry Collector dan aktifkan memory_limiter processor.'
  },
  {
    id: 'VULN-2026-0309',
    cve: 'CVE-2026-30042',
    title: 'OpenSSH RegreSSHion Variant pada Bastion Host Cadangan DR',
    quarter: 'Q3',
    fiscalYear: 2026,
    cvss: 8.1,
    severity: 'High',
    epss: 0.692,
    kev: true,
    cwe: 'CWE-362',
    cweName: 'Race Condition',
    assetDomain: 'Production Cloud',
    assetName: 'bastion-dr-site-jkt02',
    owner: 'Cloud Security Ops',
    status: 'remediated',
    discoveredDate: '2026-09-10',
    slaDays: 15,
    remediatedDate: '2026-09-16',
    vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H',
    remediationPlan: 'Upgrade paket openssh-server dan migrasi akses administratif penuh ke SSM Session.'
  },
  {
    id: 'VULN-2026-0310',
    cve: 'CVE-2026-30288',
    title: 'Kurangnya Pinning SHA pada Workflow GitHub Actions Repositori Internal',
    quarter: 'Q3',
    fiscalYear: 2026,
    cvss: 5.4,
    severity: 'Medium',
    epss: 0.149,
    kev: false,
    cwe: 'CWE-829',
    cweName: 'Inclusion of Functionality from Untrusted Control Sphere',
    assetDomain: 'Container & Kubernetes',
    assetName: 'ci-pipeline-templates',
    owner: 'DevSecOps Enablement',
    status: 'in_progress',
    discoveredDate: '2026-09-21',
    slaDays: 30,
    remediatedDate: null,
    vector: 'CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:L/A:N',
    remediationPlan: 'Wajibkan commit SHA 40-karakter penuh di seluruh workflow dan batasi GITHUB_TOKEN.'
  },
  {
    id: 'VULN-2026-0311',
    cve: 'CVE-2026-30419',
    title: 'Log Aplikasi Mencatat Alamat Email Pengguna Tanpa Masking',
    quarter: 'Q3',
    fiscalYear: 2026,
    cvss: 3.3,
    severity: 'Low',
    epss: 0.019,
    kev: false,
    cwe: 'CWE-532',
    cweName: 'Insertion of Sensitive Information into Log File',
    assetDomain: 'Data & Storage',
    assetName: 'notification-audit-stream',
    owner: 'Customer Experience',
    status: 'remediated',
    discoveredDate: '2026-09-24',
    slaDays: 90,
    remediatedDate: '2026-10-08',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N',
    remediationPlan: 'Pasang PII redaction filter otomatis pada structured logger pipeline.'
  },

  // ==================== Q4 2026 (Current Active Quarter) ====================
  {
    id: 'VULN-2026-0401',
    cve: 'CVE-2026-33107',
    title: 'Zero-Day Authentication Bypass pada Modul Reverse Proxy API Gateway',
    quarter: 'Q4',
    fiscalYear: 2026,
    cvss: 9.8,
    severity: 'Critical',
    epss: 0.953,
    kev: true,
    cwe: 'CWE-287',
    cweName: 'Improper Authentication',
    assetDomain: 'Production Cloud',
    assetName: 'kong-public-api-gw-prd',
    owner: 'Network & Edge Sec',
    status: 'remediated',
    discoveredDate: '2026-10-09',
    slaDays: 7,
    remediatedDate: '2026-10-13',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    remediationPlan: 'Deploy hotfix gateway 3.8.1, blokir normalisasi path ganda di WAF perimeter.'
  },
  {
    id: 'VULN-2026-0402',
    cve: 'CVE-2026-33482',
    title: 'Remote Code Execution pada Engine Pemroses PDF Laporan Tagihan',
    quarter: 'Q4',
    fiscalYear: 2026,
    cvss: 9.3,
    severity: 'Critical',
    epss: 0.879,
    kev: true,
    cwe: 'CWE-94',
    cweName: 'Improper Control of Generation of Code',
    assetDomain: 'Core API & Microservices',
    assetName: 'statement-pdf-renderer-prd',
    owner: 'Core Payments Squad',
    status: 'in_progress',
    discoveredDate: '2026-11-28',
    slaDays: 7,
    remediatedDate: null,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:L',
    remediationPlan: 'Isolasi worker dengan seccomp-bpf ketat dan rollout patch engine PDF v4.2.5 (staging selesai).'
  },
  {
    id: 'VULN-2026-0403',
    cve: 'CVE-2026-33715',
    title: 'Privilege Escalation Runtime Container via Syscall mount_setattr',
    quarter: 'Q4',
    fiscalYear: 2026,
    cvss: 8.8,
    severity: 'High',
    epss: 0.741,
    kev: true,
    cwe: 'CWE-269',
    cweName: 'Improper Privilege Management',
    assetDomain: 'Container & Kubernetes',
    assetName: 'containerd-runtime-prod-ap1',
    owner: 'Cloud Native Infra',
    status: 'remediated',
    discoveredDate: '2026-10-18',
    slaDays: 15,
    remediatedDate: '2026-10-26',
    vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H',
    remediationPlan: 'Upgrade containerd ke v2.0.4 pada seluruh worker pool produksi.'
  },
  {
    id: 'VULN-2026-0404',
    cve: 'CVE-2026-33990',
    title: 'GraphQL Batching & Deep Query Introspection Memungkinkan Ekstraksi Skema',
    quarter: 'Q4',
    fiscalYear: 2026,
    cvss: 7.6,
    severity: 'High',
    epss: 0.462,
    kev: false,
    cwe: 'CWE-200',
    cweName: 'Information Exposure',
    assetDomain: 'Core API & Microservices',
    assetName: 'mobile-bff-graphql-prd',
    owner: 'Customer Experience',
    status: 'open',
    discoveredDate: '2026-11-18',
    slaDays: 15,
    remediatedDate: null,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:L',
    remediationPlan: 'Nonaktifkan introspection di produksi, terapkan query depth limit <= 6 dan persisted queries.'
  },
  {
    id: 'VULN-2026-0405',
    cve: 'CVE-2026-34112',
    title: 'SSRF pada Konektor Sinkronisasi Object Storage Multi-Cloud',
    quarter: 'Q4',
    fiscalYear: 2026,
    cvss: 8.4,
    severity: 'High',
    epss: 0.615,
    kev: false,
    cwe: 'CWE-918',
    cweName: 'Server-Side Request Forgery',
    assetDomain: 'Data & Storage',
    assetName: 'datalake-replicator-svc',
    owner: 'Platform Data Ops',
    status: 'remediated',
    discoveredDate: '2026-10-27',
    slaDays: 15,
    remediatedDate: '2026-11-05',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N',
    remediationPlan: 'Validasi hostname tujuan terhadap daftar bucket terotorisasi dan blokir RFC1918.'
  },
  {
    id: 'VULN-2026-0406',
    cve: 'CVE-2026-34388',
    title: 'Token Refresh WebAuthn Tidak Dicabut Saat Perubahan Peran Pengguna',
    quarter: 'Q4',
    fiscalYear: 2026,
    cvss: 7.4,
    severity: 'High',
    epss: 0.338,
    kev: false,
    cwe: 'CWE-613',
    cweName: 'Insufficient Session Expiration',
    assetDomain: 'Identity & Endpoint',
    assetName: 'passkey-session-broker',
    owner: 'IAM & Zero Trust',
    status: 'in_progress',
    discoveredDate: '2026-11-29',
    slaDays: 15,
    remediatedDate: null,
    vector: 'CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:N',
    remediationPlan: 'Kirim event revokasi sesi real-time saat mutasi klaim RBAC terjadi.'
  },
  {
    id: 'VULN-2026-0407',
    cve: 'CVE-2026-34604',
    title: 'Reflected XSS pada Parameter Filter Pencarian Dokumentasi Developer',
    quarter: 'Q4',
    fiscalYear: 2026,
    cvss: 6.1,
    severity: 'Medium',
    epss: 0.271,
    kev: false,
    cwe: 'CWE-79',
    cweName: 'Cross-Site Scripting (XSS)',
    assetDomain: 'Production Cloud',
    assetName: 'devportal-docs.corp.example',
    owner: 'Integration Engineering',
    status: 'remediated',
    discoveredDate: '2026-11-04',
    slaDays: 30,
    remediatedDate: '2026-11-15',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
    remediationPlan: 'Hapus penggunaan innerHTML pada komponen hasil pencarian dan kunci CSP script-src self.'
  },
  {
    id: 'VULN-2026-0408',
    cve: 'CVE-2026-34820',
    title: 'Image Registry Webhook Mengizinkan Koneksi TLS Tanpa Verifikasi OCSP',
    quarter: 'Q4',
    fiscalYear: 2026,
    cvss: 5.8,
    severity: 'Medium',
    epss: 0.132,
    kev: false,
    cwe: 'CWE-295',
    cweName: 'Improper Certificate Validation',
    assetDomain: 'Container & Kubernetes',
    assetName: 'harbor-webhook-notifier',
    owner: 'DevSecOps Enablement',
    status: 'open',
    discoveredDate: '2026-11-24',
    slaDays: 30,
    remediatedDate: null,
    vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N',
    remediationPlan: 'Aktifkan strict certificate chain & OCSP stapling verification pada klien TLS Go.'
  },
  {
    id: 'VULN-2026-0409',
    cve: 'CVE-2026-35011',
    title: 'Kebijakan Rotasi Kunci KMS Melebihi 180 Hari pada Vault Arsip Sekunder',
    quarter: 'Q4',
    fiscalYear: 2026,
    cvss: 4.9,
    severity: 'Medium',
    epss: 0.064,
    kev: false,
    cwe: 'CWE-320',
    cweName: 'Key Management Errors',
    assetDomain: 'Data & Storage',
    assetName: 'kms-compliance-vault-ap1',
    owner: 'Cloud Security Ops',
    status: 'remediated',
    discoveredDate: '2026-11-10',
    slaDays: 30,
    remediatedDate: '2026-11-22',
    vector: 'CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:N/A:N',
    remediationPlan: 'Aktifkan rotasi kunci otomatis 90 hari melalui modul Terraform IaC.'
  },
  {
    id: 'VULN-2026-0410',
    cve: 'CVE-2026-35199',
    title: 'Klien VPN Laptop Korporat Menyimpan Cache DNS Lokal Pasca Disconnect',
    quarter: 'Q4',
    fiscalYear: 2026,
    cvss: 3.5,
    severity: 'Low',
    epss: 0.031,
    kev: false,
    cwe: 'CWE-212',
    cweName: 'Improper Removal of Sensitive Information',
    assetDomain: 'Identity & Endpoint',
    assetName: 'ztna-client-win11-fleet',
    owner: 'Corporate SecOps',
    status: 'open',
    discoveredDate: '2026-12-01',
    slaDays: 90,
    remediatedDate: null,
    vector: 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N',
    remediationPlan: 'Jadwalkan pembaruan klien ZTNA v5.4.1 dengan hook flush-dns saat sesi berakhir.'
  },
  {
    id: 'VULN-2026-0411',
    cve: 'CVE-2026-35302',
    title: 'Critical Deserialization Flaw pada Worker Antrean Rekonsiliasi Malam',
    quarter: 'Q4',
    fiscalYear: 2026,
    cvss: 9.1,
    severity: 'Critical',
    epss: 0.812,
    kev: false,
    cwe: 'CWE-502',
    cweName: 'Deserialization of Untrusted Data',
    assetDomain: 'Core API & Microservices',
    assetName: 'recon-batch-engine-prd',
    owner: 'Core Payments Squad',
    status: 'open',
    discoveredDate: '2026-12-04',
    slaDays: 7,
    remediatedDate: null,
    vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:L',
    remediationPlan: 'Migrasi serialisasi objek biner ke skema JSON ketat tervalidasi sebelum batas SLA 11 Des.'
  }
];

/**
 * Return immutable validated baseline dataset.
 */
export function getBaselineDataset() {
  return RAW_BASELINE_FINDINGS.map((item, idx) => {
    const validated = validateVulnerabilityRecord(item, idx + 1);
    if (!validated.ok) {
      throw new Error(`Invalid baseline record: ${validated.error}`);
    }
    return validated.value;
  });
}

function parseIsoUtc(isoStr) {
  const [y, m, d] = isoStr.split('-').map(Number);
  return Date.UTC(y, m - 1, d);
}

function addDaysIso(isoStr, days) {
  const ms = parseIsoUtc(isoStr) + days * 86400000;
  const dt = new Date(ms);
  const y = dt.getUTCFullYear();
  const m = String(dt.getUTCMonth() + 1).padStart(2, '0');
  const d = String(dt.getUTCDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function diffDays(startIso, endIso) {
  const diff = Math.round((parseIsoUtc(endIso) - parseIsoUtc(startIso)) / 86400000);
  return Math.max(0, diff);
}

/**
 * Evaluate SLA compliance and aging for a single vulnerability record.
 */
export function evaluateSla(record, refDateIso = REFERENCE_DATE_ISO) {
  const dueDate = addDaysIso(record.discoveredDate, record.slaDays);
  const isClosed = record.status === 'remediated';
  const isAccepted = record.status === 'risk_accepted';

  if (isClosed) {
    const resolutionDays = diffDays(record.discoveredDate, record.remediatedDate || record.discoveredDate);
    const metSla = resolutionDays <= record.slaDays;
    return {
      dueDate,
      elapsedDays: resolutionDays,
      remainingDays: record.slaDays - resolutionDays,
      isOverdue: !metSla,
      metSla,
      label: metSla ? `Selesai ${resolutionDays}h (<= ${record.slaDays}h)` : `Selesai ${resolutionDays}h (+${resolutionDays - record.slaDays}h SLA)`
    };
  }

  const elapsedDays = diffDays(record.discoveredDate, refDateIso);
  const remainingDays = record.slaDays - elapsedDays;
  const isOverdue = !isAccepted && remainingDays < 0;

  let label = `${remainingDays}h tersisa`;
  if (isAccepted) {
    label = 'Risiko Diterima';
  } else if (isOverdue) {
    label = `Lewat ${Math.abs(remainingDays)}h`;
  } else if (remainingDays === 0) {
    label = 'Jatuh tempo hari ini';
  }

  return {
    dueDate,
    elapsedDays,
    remainingDays,
    isOverdue,
    metSla: !isOverdue,
    label
  };
}

function summarizeSlice(records, refDateIso) {
  const total = records.length;
  let openCount = 0;
  let inProgressCount = 0;
  let remediatedCount = 0;
  let acceptedCount = 0;
  let criticalActiveCount = 0;
  let kevActiveCount = 0;
  let highEpssActiveCount = 0;
  let slaCompliantCount = 0;
  let overdueActiveCount = 0;
  let mttrSum = 0;

  const activeBySeverity = { Critical: 0, High: 0, Medium: 0, Low: 0 };

  for (const rec of records) {
    const sla = evaluateSla(rec, refDateIso);
    const isActive = rec.status === 'open' || rec.status === 'in_progress';

    if (rec.status === 'open') openCount += 1;
    if (rec.status === 'in_progress') inProgressCount += 1;
    if (rec.status === 'remediated') {
      remediatedCount += 1;
      mttrSum += sla.elapsedDays;
    }
    if (rec.status === 'risk_accepted') acceptedCount += 1;

    if (isActive) {
      activeBySeverity[rec.severity] = (activeBySeverity[rec.severity] || 0) + 1;
      if (rec.severity === 'Critical') criticalActiveCount += 1;
      if (rec.kev) kevActiveCount += 1;
      if (rec.epss >= 0.5) highEpssActiveCount += 1;
      if (sla.isOverdue) overdueActiveCount += 1;
    }

    if (sla.metSla) {
      slaCompliantCount += 1;
    }
  }

  const activeTotal = openCount + inProgressCount;
  const actionableTotal = total - acceptedCount;
  const remediationRate = actionableTotal > 0
    ? Math.round((remediatedCount / actionableTotal) * 1000) / 10
    : 100;
  const mttrDays = remediatedCount > 0
    ? Math.round((mttrSum / remediatedCount) * 10) / 10
    : 0;
  const slaComplianceRate = total > 0
    ? Math.round((slaCompliantCount / total) * 1000) / 10
    : 100;

  return {
    total,
    activeTotal,
    openCount,
    inProgressCount,
    remediatedCount,
    acceptedCount,
    remediationRate,
    criticalActiveCount,
    kevActiveCount,
    highEpssActiveCount,
    mttrDays,
    slaComplianceRate,
    overdueActiveCount,
    activeBySeverity
  };
}

/**
 * Compute complete quarterly dashboard analytics, QoQ comparisons, severity & asset breakdowns.
 */
export function computeDashboardAnalytics(allRecords, selectedQuarter = 'Q4', selectedDomain = 'ALL', refDateIso = REFERENCE_DATE_ISO) {
  const domainScoped = selectedDomain === 'ALL'
    ? allRecords
    : allRecords.filter((r) => r.assetDomain === selectedDomain);

  const quarterScoped = selectedQuarter === 'ALL'
    ? domainScoped
    : domainScoped.filter((r) => r.quarter === selectedQuarter);

  const currentSummary = summarizeSlice(quarterScoped, refDateIso);

  // Previous quarter comparison (QoQ)
  let previousQuarter = null;
  let previousSummary = null;
  const qIdx = ALLOWED_QUARTERS.indexOf(selectedQuarter);
  if (qIdx > 0) {
    previousQuarter = ALLOWED_QUARTERS[qIdx - 1];
    const prevRecords = domainScoped.filter((r) => r.quarter === previousQuarter);
    previousSummary = summarizeSlice(prevRecords, refDateIso);
  }

  // Quarterly Trend Series (Q1..Q4) with cumulative carried-over backlog
  let runningBacklog = 0;
  const quarterlySeries = ALLOWED_QUARTERS.map((q) => {
    const qRecs = domainScoped.filter((r) => r.quarter === q);
    const stats = summarizeSlice(qRecs, refDateIso);
    runningBacklog += stats.activeTotal;
    return {
      quarter: q,
      discovered: stats.total,
      remediated: stats.remediatedCount,
      activeInQuarter: stats.activeTotal,
      cumulativeBacklog: runningBacklog,
      mttrDays: stats.mttrDays,
      slaComplianceRate: stats.slaComplianceRate
    };
  });

  // Severity x SLA Compliance & MTTR breakdown on current scope
  const severityBreakdown = ALLOWED_SEVERITIES.map((sev) => {
    const sevRecs = quarterScoped.filter((r) => r.severity === sev);
    let remediated = 0;
    let onTrackActive = 0;
    let overdueActive = 0;
    let accepted = 0;
    let mttrSum = 0;

    for (const r of sevRecs) {
      const sla = evaluateSla(r, refDateIso);
      if (r.status === 'remediated') {
        remediated += 1;
        mttrSum += sla.elapsedDays;
      } else if (r.status === 'risk_accepted') {
        accepted += 1;
      } else if (sla.isOverdue) {
        overdueActive += 1;
      } else {
        onTrackActive += 1;
      }
    }

    return {
      severity: sev,
      total: sevRecs.length,
      remediated,
      onTrackActive,
      overdueActive,
      accepted,
      mttrDays: remediated > 0 ? Math.round((mttrSum / remediated) * 10) / 10 : null,
      slaTargetDays: defaultSlaDaysForSeverity(sev)
    };
  });

  // Asset Domain Exposure breakdown
  const domainBreakdown = ALLOWED_DOMAINS.map((dom) => {
    const domRecs = (selectedQuarter === 'ALL'
      ? allRecords
      : allRecords.filter((r) => r.quarter === selectedQuarter)
    ).filter((r) => r.assetDomain === dom);

    const stats = summarizeSlice(domRecs, refDateIso);
    return {
      domain: dom,
      total: stats.total,
      active: stats.activeTotal,
      remediated: stats.remediatedCount,
      overdue: stats.overdueActiveCount,
      remediationRate: stats.remediationRate
    };
  });

  // Top CWE Weakness Categories
  const cweMap = new Map();
  for (const r of quarterScoped) {
    const entry = cweMap.get(r.cwe) || { cwe: r.cwe, name: r.cweName, count: 0 };
    entry.count += 1;
    cweMap.set(r.cwe, entry);
  }
  const topCwes = Array.from(cweMap.values())
    .sort((a, b) => b.count - a.count)
    .slice(0, 6);

  return {
    scopedRecords: quarterScoped,
    current: currentSummary,
    previousQuarter,
    previous: previousSummary,
    quarterlySeries,
    severityBreakdown,
    domainBreakdown,
    topCwes
  };
}
