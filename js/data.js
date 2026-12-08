/**
 * Quarterly Vulnerability Assessment (VA) Dataset & Telemetry Engine (FY 2026)
 * Structured in the 13-column Enterprise VA Matrix format:
 * No | Status | Services / Product | Asset Name | IP Address / URL |
 * Critical | High | Medium | Link Report | Vulnerability | Action Plan | Doc Tambahan | Email_PIC
 *
 * SECURITY NOTE: All baseline URLs, IPs, report links, and PIC emails in this public repository
 * strictly use RFC 2606 (*.corp.example) and RFC 5737 documentation IP blocks (192.0.2.0/24,
 * 198.51.100.0/24, 203.0.113.0/24) so zero real production CDE targets are exposed publicly.
 */

import {
  ALLOWED_QUARTERS,
  ALLOWED_SERVICES,
  ALLOWED_SEVERITIES,
  defaultSlaDaysForSeverity,
  validateVulnerabilityRecord
} from './security.js';

export const REFERENCE_DATE_ISO = '2026-12-08';

const RAW_BASELINE_ASSESSMENTS = [
  // ==================== Q1 2026 ====================
  {
    id: 'VA-2026-101',
    quarter: 'Q1',
    fiscalYear: 2026,
    status: 'Closed',
    serviceProduct: 'Payment Gateway',
    assetName: 'PG Checkout Tokenization API',
    targets: ['https://checkout-pg.corp.example/', '203.0.113.11:443'],
    critical: 1,
    high: 2,
    medium: 5,
    reportName: 'Report_https__checkout-pg.corp.example__2026-01-18.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q1/Report_checkout-pg_2026-01-18.pdf',
    findings: [
      '-SQL Injection on Token Lookup Parameter (1)',
      'JWT Signature Bypass via Unverified JKU Header (1)',
      'Broken Object Level Authorization (BOLA) on Receipt Endpoint (1)',
      'Cookie with Insecure or Improper or Missing SameSite attribute (2)',
      'Missing Content-Security-Policy (CSP) frame-ancestors directive (2)',
      'Server Version Banner Disclosure on Edge Proxy (1)'
    ].join('\n'),
    actionPlan: 'Parameterized query pada modul tokenisasi, kunci JWKS allowlist statis, aktifkan CSP ketat, dan re-test DAST.',
    additionalDoc: 'BA-REM-2026-Q1-01 (JIRA-PG-1104)',
    emailPic: 'pg-core-sec@corp.example',
    discoveredDate: '2026-01-18',
    slaDays: 7,
    remediatedDate: '2026-01-24'
  },
  {
    id: 'VA-2026-102',
    quarter: 'Q1',
    fiscalYear: 2026,
    status: 'Closed',
    serviceProduct: 'Identity & SSO (IAM)',
    assetName: 'Enterprise OAuth2 & OIDC Broker',
    targets: ['https://sso-idp.corp.example/oauth2/', '203.0.113.20:443'],
    critical: 1,
    high: 1,
    medium: 4,
    reportName: 'Report_https__sso-idp.corp.example__2026-01-29.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q1/Report_sso-idp_2026-01-29.pdf',
    findings: [
      '-Open Redirect & Authorization Code Leak on OIDC Callback (1)',
      'Insufficient Rate Limiting on MFA OTP Verification (1)',
      'Missing Secure Attribute in Encrypted Session (SSL) Cookie (2)',
      'Missing or insecure Cross-Origin-Opener-Policy (COOP) header (1)',
      'Strict-Transport-Security max-age below 1 year (1)'
    ].join('\n'),
    actionPlan: 'Validasi exact-match redirect_uri, pasang sliding-window rate limiter 5x/menit, dan setel flag Secure; HttpOnly; SameSite=Lax.',
    additionalDoc: 'BA-REM-2026-Q1-02 (JIRA-IAM-882)',
    emailPic: 'iam-lead@corp.example',
    discoveredDate: '2026-01-29',
    slaDays: 7,
    remediatedDate: '2026-02-04'
  },
  {
    id: 'VA-2026-103',
    quarter: 'Q1',
    fiscalYear: 2026,
    status: 'Closed',
    serviceProduct: 'Core Settlement & Ledger',
    assetName: 'Partner Recon & Settlement Engine',
    targets: ['https://settlement-api.corp.example/v2/', '198.51.100.34:8443'],
    critical: 0,
    high: 2,
    medium: 4,
    reportName: 'Report_https__settlement-api.corp.example__2026-02-11.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q1/Report_settlement-api_2026-02-11.pdf',
    findings: [
      '-ADNS Blind SSRF on Partner Callback Validator (1)',
      'XML External Entity (XXE) on Batch Recon Parser (1)',
      'Missing or insecure Cross-Origin-Resource-Policy (CORP) header (2)',
      'Verbose Stack Trace Enabled on Error 500 Response (2)'
    ].join('\n'),
    actionPlan: 'Matikan external DTD pada parser XML, wajibkan egress proxy allowlist untuk webhook mitra, dan matikan stack trace produksi.',
    additionalDoc: 'BA-REM-2026-Q1-03 (JIRA-SET-409)',
    emailPic: 'settlement-dev@corp.example',
    discoveredDate: '2026-02-11',
    slaDays: 15,
    remediatedDate: '2026-02-23'
  },
  {
    id: 'VA-2026-104',
    quarter: 'Q1',
    fiscalYear: 2026,
    status: 'Closed',
    serviceProduct: 'Merchant Portal & API',
    assetName: 'Merchant Self-Service Onboarding Web',
    targets: ['https://merchant.corp.example/', '203.0.113.55:443'],
    critical: 0,
    high: 1,
    medium: 6,
    reportName: 'Report_https__merchant.corp.example__2026-02-24.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q1/Report_merchant_2026-02-24.pdf',
    findings: [
      '-Stored XSS on Merchant Storefront Profile Description (1)',
      'Check for SRI (Subresource Integrity) support (2)',
      'Cookie with Insecure or Improper or Missing SameSite attribute (2)',
      'Missing or insecure Cross-Origin-Embedder-Policy (COEP) header (1)',
      'Autocomplete Enabled on Sensitive Bank Account Field (1)'
    ].join('\n'),
    actionPlan: 'Hapus rendering innerHTML dan self-host seluruh aset statis dengan CSP script-src self.',
    additionalDoc: 'BA-REM-2026-Q1-04 (JIRA-MER-315)',
    emailPic: 'merchant-portal@corp.example',
    discoveredDate: '2026-02-24',
    slaDays: 15,
    remediatedDate: '2026-03-08'
  },
  {
    id: 'VA-2026-105',
    quarter: 'Q1',
    fiscalYear: 2026,
    status: 'Closed',
    serviceProduct: 'Cloud CDE & Kubernetes',
    assetName: 'EKS CDE Ingress & Bastion Segment',
    targets: ['198.51.100.64/27', 'https://k8s-cde-gw.corp.example:6443'],
    critical: 0,
    high: 1,
    medium: 3,
    reportName: 'Report_k8s-cde-gw.corp.example__2026-03-07.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q1/Report_k8s-cde-gw_2026-03-07.pdf',
    findings: [
      '-Privileged Pod Security Context Allowed in Staging-Bridge Namespace (1)',
      'TLS 1.1 Weak Cipher Suites Accepted on Legacy Ingress Listener (2)',
      'Prometheus Metrics Endpoint Accessible Within VPC Without mTLS (1)'
    ].join('\n'),
    actionPlan: 'Terapkan Kubernetes Pod Security Admission restricted mode dan hanya izinkan TLS 1.2/1.3 AEAD ciphers.',
    additionalDoc: 'BA-REM-2026-Q1-05 (JIRA-INF-990)',
    emailPic: 'cloud-cde-infra@corp.example',
    discoveredDate: '2026-03-07',
    slaDays: 15,
    remediatedDate: '2026-03-19'
  },
  {
    id: 'VA-2026-106',
    quarter: 'Q1',
    fiscalYear: 2026,
    status: 'Risk Accepted',
    serviceProduct: 'Core Settlement & Ledger',
    assetName: 'Legacy B2B Host-to-Host SFTP/TLS Gateway',
    targets: ['203.0.113.99:443', 'https://b2b-legacy-h2h.corp.example/'],
    critical: 0,
    high: 0,
    medium: 3,
    reportName: 'Report_https__b2b-legacy-h2h.corp.example__2026-03-16.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q1/Report_b2b-legacy_2026-03-16.pdf',
    findings: [
      '-TLS CBC Mode Cipher Suite Enabled for Legacy Bank Partner (2)',
      'Missing Permissions-Policy Header on Static Status Endpoint (1)'
    ].join('\n'),
    actionPlan: 'Isolasi trafik melalui dedicated IPsec/mTLS tunnel khusus IP mitra terdaftar hingga migrasi API v3 selesai akhir FY 2026.',
    additionalDoc: 'EXCEPTION-2026-004 (Approved by CISO)',
    emailPic: 'network-sec@corp.example',
    discoveredDate: '2026-03-16',
    slaDays: 30,
    remediatedDate: null
  },

  // ==================== Q2 2026 ====================
  {
    id: 'VA-2026-201',
    quarter: 'Q2',
    fiscalYear: 2026,
    status: 'Closed',
    serviceProduct: 'Payment Gateway',
    assetName: 'PG 3DSv2 Access Control Server (ACS) Proxy',
    targets: ['https://acs-3ds.corp.example/', '203.0.113.16:443', '203.0.113.17:443'],
    critical: 1,
    high: 1,
    medium: 5,
    reportName: 'Report_https__acs-3ds.corp.example__2026-04-09.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q2/Report_acs-3ds_2026-04-09.pdf',
    findings: [
      '-Deserialization RCE on Event Connector Payload (1)',
      'HTTP Request Smuggling (CL.TE) on Frontend Proxy (1)',
      'Check for SRI (Subresource Integrity) support (2)',
      'Missing Secure Attribute in Encrypted Session (SSL) Cookie (2)',
      'Missing X-Content-Type-Options nosniff header (1)'
    ].join('\n'),
    actionPlan: 'Upgrade pustaka konektor ke v3.8.2 dengan strict class allowlist serta aktifkan normalisasi HTTP/2 ke upstream.',
    additionalDoc: 'BA-REM-2026-Q2-01 (JIRA-PG-1420)',
    emailPic: 'pg-core-sec@corp.example',
    discoveredDate: '2026-04-09',
    slaDays: 7,
    remediatedDate: '2026-04-14'
  },
  {
    id: 'VA-2026-202',
    quarter: 'Q2',
    fiscalYear: 2026,
    status: 'Closed',
    serviceProduct: 'Merchant Portal & API',
    assetName: 'Merchant Billing & E-Invoice Service',
    targets: ['https://invoice-merchant.corp.example/', '203.0.113.58:443'],
    critical: 0,
    high: 2,
    medium: 6,
    reportName: 'Report_https__invoice-merchant.corp.example__2026-04-22.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q2/Report_invoice-merchant_2026-04-22.pdf',
    findings: [
      '-IDOR / BOLA on PDF Invoice Download Endpoint (1)',
      'ADNS Blind SSRF on Custom Merchant Logo URL Fetcher (1)',
      'Cookie with Insecure or Improper or Missing SameSite attribute (3)',
      'Missing or insecure Cross-Origin-Opener-Policy (COOP) header (1)',
      'Missing or insecure Cross-Origin-Embedder-Policy (COEP) header (1)',
      'Missing or insecure Cross-Origin-Resource-Policy (CORP) header (1)'
    ].join('\n'),
    actionPlan: 'Wajibkan validasi kepemilikan merchant_tenant_id di middleware otorisasi dan blokir resolusi DNS ke IP privat RFC1918/IMDS.',
    additionalDoc: 'BA-REM-2026-Q2-02 (JIRA-MER-512)',
    emailPic: 'merchant-portal@corp.example',
    discoveredDate: '2026-04-22',
    slaDays: 15,
    remediatedDate: '2026-05-03'
  },
  {
    id: 'VA-2026-203',
    quarter: 'Q2',
    fiscalYear: 2026,
    status: 'Closed',
    serviceProduct: 'Cloud CDE & Kubernetes',
    assetName: 'Harbor Container Registry & CI Runner Pool',
    targets: ['https://harbor-cde.corp.example/', '198.51.100.140:443'],
    critical: 1,
    high: 1,
    medium: 3,
    reportName: 'Report_https__harbor-cde.corp.example__2026-05-08.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q2/Report_harbor-cde_2026-05-08.pdf',
    findings: [
      '-Linux Kernel Out-of-Bounds Write Privilege Escalation on Node AMI (1)',
      'Outdated Base Image Libraries (libexpat / openssl) in Golden Image (1)',
      'Webhook Endpoint Allows Unpinned Self-Signed Certs in Test Project (2)',
      'Missing Referrer-Policy no-referrer on Registry Portal (1)'
    ].join('\n'),
    actionPlan: 'Rolling replacement seluruh worker node memakai AMI kernel 6.8-patched dan wajibkan Cosign + Trivy gate.',
    additionalDoc: 'BA-REM-2026-Q2-03 (JIRA-INF-1180)',
    emailPic: 'cloud-cde-infra@corp.example',
    discoveredDate: '2026-05-08',
    slaDays: 7,
    remediatedDate: '2026-05-14'
  },
  {
    id: 'VA-2026-204',
    quarter: 'Q2',
    fiscalYear: 2026,
    status: 'Closed',
    serviceProduct: 'Core Settlement & Ledger',
    assetName: 'Core Ledger PostgreSQL Cluster & Backup Cron',
    targets: ['192.0.2.50:5432', '192.0.2.51:5432', 'postgres://ledger-db.corp.example:5432/ledger'],
    critical: 0,
    high: 2,
    medium: 2,
    reportName: 'Report_ledger-db.corp.example__2026-05-19.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q2/Report_ledger-db_2026-05-19.pdf',
    findings: [
      '-Static Service Account Password Stored in Legacy Backup Script (1)',
      'PostgreSQL Minor Version Vulnerable to Session Memory Read (1)',
      'Database Audit Logging Not Forwarding DDL Events to SIEM (2)'
    ].join('\n'),
    actionPlan: 'Migrasi autentikasi backup ke IAM RDS short-lived token, upgrade engine minor PostgreSQL, dan aktifkan pgaudit.',
    additionalDoc: 'BA-REM-2026-Q2-04 (JIRA-DATA-204)',
    emailPic: 'dba-platform@corp.example',
    discoveredDate: '2026-05-19',
    slaDays: 15,
    remediatedDate: '2026-05-30'
  },
  {
    id: 'VA-2026-205',
    quarter: 'Q2',
    fiscalYear: 2026,
    status: 'Closed',
    serviceProduct: 'Identity & SSO (IAM)',
    assetName: 'Corporate Portal Login & Password Reset Web',
    targets: ['https://login.corp.example/', '203.0.113.21:443'],
    critical: 0,
    high: 0,
    medium: 6,
    reportName: 'Report_https__login.corp.example__2026-06-04.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q2/Report_login_2026-06-04.pdf',
    findings: [
      '-DOM-Based XSS Sink in Legacy ReturnUrl Query Handler (1)',
      'Check for SRI (Subresource Integrity) support (2)',
      'Cookie with Insecure or Improper or Missing SameSite attribute (2)',
      'Account Enumeration via Timing Difference on Reset Form (1)'
    ].join('\n'),
    actionPlan: 'Hapus handler ReturnUrl berbasis eval/location, seragamkan waktu respons reset password, dan terapkan SameSite=Strict.',
    additionalDoc: 'BA-REM-2026-Q2-05 (JIRA-IAM-940)',
    emailPic: 'iam-lead@corp.example',
    discoveredDate: '2026-06-04',
    slaDays: 30,
    remediatedDate: '2026-06-19'
  },
  {
    id: 'VA-2026-206',
    quarter: 'Q2',
    fiscalYear: 2026,
    status: 'Closed',
    serviceProduct: 'Merchant Portal & API',
    assetName: 'Internal Ops Backoffice Console',
    targets: ['https://ops-console.corp.example:8443/', '192.0.2.88:8443'],
    critical: 0,
    high: 0,
    medium: 4,
    reportName: 'Report_https__ops-console.corp.example__2026-06-16.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q2/Report_ops-console_2026-06-16.pdf',
    findings: [
      '-Cookie with Insecure or Improper or Missing SameSite attribute (2)',
      'Missing or insecure Cross-Origin-Opener-Policy (COOP) header (1)',
      'Session Idle Timeout Exceeds 30 Minutes Policy for Backoffice (1)'
    ].join('\n'),
    actionPlan: 'Turunkan session idle timeout ke 15 menit sesuai PCI-DSS v4.0 Req 8.2.8 dan tambahkan header COOP/CORP.',
    additionalDoc: 'BA-REM-2026-Q2-06 (JIRA-OPS-119)',
    emailPic: 'internal-tools@corp.example',
    discoveredDate: '2026-06-16',
    slaDays: 30,
    remediatedDate: '2026-07-02'
  },

  // ==================== Q3 2026 ====================
  {
    id: 'VA-2026-301',
    quarter: 'Q3',
    fiscalYear: 2026,
    status: 'Closed',
    serviceProduct: 'Cloud CDE & Kubernetes',
    assetName: 'Perimeter VPN Concentrator & DR Bastion',
    targets: ['https://vpn-edge-dc01.corp.example/', '203.0.113.2:443', '203.0.113.250:22'],
    critical: 1,
    high: 1,
    medium: 2,
    reportName: 'Report_vpn-edge-dc01.corp.example__2026-07-07.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q3/Report_vpn-edge_2026-07-07.pdf',
    findings: [
      '-Unauthenticated Command Injection on Edge VPN Management Portal (1)',
      'OpenSSH RegreSSHion Race Condition on DR Bastion Host (1)',
      'SNMPv2c Community Read Enabled on Internal Management VLAN (2)'
    ].join('\n'),
    actionPlan: 'Patch darurat appliance VPN dalam 48 jam, tutup management UI dari WAN publik, dan upgrade OpenSSH ke versi patched.',
    additionalDoc: 'BA-REM-2026-Q3-01 (INC-SEC-071)',
    emailPic: 'network-sec@corp.example',
    discoveredDate: '2026-07-07',
    slaDays: 7,
    remediatedDate: '2026-07-10'
  },
  {
    id: 'VA-2026-302',
    quarter: 'Q3',
    fiscalYear: 2026,
    status: 'Closed',
    serviceProduct: 'Payment Gateway',
    assetName: 'PG QRIS & Virtual Account Notification Engine',
    targets: ['https://qris-notify-pg.corp.example/', '203.0.113.18:443'],
    critical: 1,
    high: 1,
    medium: 5,
    reportName: 'Report_https__qris-notify-pg.corp.example__2026-07-21.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q3/Report_qris-notify_2026-07-21.pdf',
    findings: [
      '-Improper HMAC Signature Verification on Incoming Acquirer Webhook (1)',
      'Prototype Pollution in JSON Payload Normalizer (1)',
      'Missing Secure Attribute in Encrypted Session (SSL) Cookie (2)',
      'Missing or insecure Cross-Origin-Resource-Policy (CORP) header (2)',
      'Rate Limit Header Exposes Backend Bucket Capacity (1)'
    ].join('\n'),
    actionPlan: 'Wajibkan constant-time HMAC-SHA256 verification dengan timestamp replay window <= 300 detik dan perbarui parser JSON.',
    additionalDoc: 'BA-REM-2026-Q3-02 (JIRA-PG-1788)',
    emailPic: 'pg-core-sec@corp.example',
    discoveredDate: '2026-07-21',
    slaDays: 7,
    remediatedDate: '2026-07-26'
  },
  {
    id: 'VA-2026-303',
    quarter: 'Q3',
    fiscalYear: 2026,
    status: 'Closed',
    serviceProduct: 'Identity & SSO (IAM)',
    assetName: 'SAML Enterprise Federation Bridge',
    targets: ['https://saml-bridge.corp.example/sso/acs', '203.0.113.19:443'],
    critical: 0,
    high: 1,
    medium: 4,
    reportName: 'Report_https__saml-bridge.corp.example__2026-08-12.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q3/Report_saml-bridge_2026-08-12.pdf',
    findings: [
      '-SAML Response Wrapping Signature Exclusion Bypass (1)',
      'Check for SRI (Subresource Integrity) support (2)',
      'Missing or insecure Cross-Origin-Opener-Policy (COOP) header (1)',
      'Missing or insecure Cross-Origin-Embedder-Policy (COEP) header (1)'
    ].join('\n'),
    actionPlan: 'Aktifkan validasi XSD ketat dan tolak dokumen SAML dengan multiple Assertion elements.',
    additionalDoc: 'BA-REM-2026-Q3-03 (JIRA-IAM-1044)',
    emailPic: 'iam-lead@corp.example',
    discoveredDate: '2026-08-12',
    slaDays: 15,
    remediatedDate: '2026-08-21'
  },
  {
    id: 'VA-2026-304',
    quarter: 'Q3',
    fiscalYear: 2026,
    status: 'Closed',
    serviceProduct: 'Merchant Portal & API',
    assetName: 'Merchant Settlement Audit CSV Exporter',
    targets: ['https://merchant.corp.example/api/v2/reports/', '203.0.113.55:443'],
    critical: 0,
    high: 0,
    medium: 5,
    reportName: 'Report_https__merchant.corp.example_reports__2026-08-26.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q3/Report_merchant-reports_2026-08-26.pdf',
    findings: [
      '-CSV Formula Injection (CWE-1236) in Merchant Reference Note Export (2)',
      'Cookie with Insecure or Improper or Missing SameSite attribute (2)',
      'Missing Cache-Control no-store on Financial Report Download (1)'
    ].join('\n'),
    actionPlan: 'Netralisasi karakter awal (=, +, -, @, TAB, CR) pada generator CSV dan pasang Cache-Control: no-store, private.',
    additionalDoc: 'BA-REM-2026-Q3-04 (JIRA-MER-690)',
    emailPic: 'merchant-portal@corp.example',
    discoveredDate: '2026-08-26',
    slaDays: 30,
    remediatedDate: '2026-09-08'
  },
  {
    id: 'VA-2026-305',
    quarter: 'Q3',
    fiscalYear: 2026,
    status: 'Closed',
    serviceProduct: 'Cloud CDE & Kubernetes',
    assetName: 'CDE FinOps & Telemetry Collector Agents',
    targets: ['198.51.100.65:6443', 'grpc://otel-cde.corp.example:4317'],
    critical: 0,
    high: 1,
    medium: 2,
    reportName: 'Report_otel-cde.corp.example__2026-09-09.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q3/Report_otel-cde_2026-09-09.pdf',
    findings: [
      '-Over-Permissive ClusterRole Wildcard Grants Secret Read Access (1)',
      'Unbounded gRPC Batch Allocation DoS in Telemetry Collector (2)'
    ].join('\n'),
    actionPlan: 'Batasi RBAC Role hanya ke resource metrics read-only dan aktifkan memory_limiter pada OpenTelemetry Collector.',
    additionalDoc: 'BA-REM-2026-Q3-05 (JIRA-INF-1310)',
    emailPic: 'cloud-cde-infra@corp.example',
    discoveredDate: '2026-09-09',
    slaDays: 15,
    remediatedDate: '2026-09-18'
  },
  {
    id: 'VA-2026-306',
    quarter: 'Q3',
    fiscalYear: 2026,
    status: 'On Progress',
    serviceProduct: 'Core Settlement & Ledger',
    assetName: 'Internal CI/CD Pipeline Shared Workflows',
    targets: ['https://git-runners.corp.example/', '198.51.100.145:443'],
    critical: 0,
    high: 0,
    medium: 3,
    reportName: 'Report_git-runners.corp.example__2026-09-22.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q3/Report_git-runners_2026-09-22.pdf',
    findings: [
      '-Unpinned Mutable Tag References in Legacy Build Workflows (2)',
      'Excessive Default GITHUB_TOKEN Write Scope on Release Action (1)'
    ].join('\n'),
    actionPlan: 'Pin seluruh reusable workflows ke 40-char commit SHA penuh dan setel permissions: contents: read secara global.',
    additionalDoc: 'JIRA-DEVSEC-211 (85% migrated)',
    emailPic: 'devsecops@corp.example',
    discoveredDate: '2026-09-22',
    slaDays: 30,
    remediatedDate: null
  },

  // ==================== Q4 2026 (Current Active Quarter) ====================
  {
    id: 'VA-2026-401',
    quarter: 'Q4',
    fiscalYear: 2026,
    status: 'Open',
    serviceProduct: 'Payment Gateway',
    assetName: 'CDE Reporting / PG Cloud CDE',
    targets: ['https://pg-cde-report.corp.example/', '203.0.113.14:443'],
    critical: 0,
    high: 1,
    medium: 12,
    reportName: 'Report_https__pg-cde.corp.example__2026-11-26.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q4/Report_pg-cde_2026-11-26.pdf',
    findings: [
      '-ADNS Blind SSRF (1)',
      'Check for SRI (Subresource Integrity) support (3)',
      'Cookie with Insecure or Improper or Missing SameSite attribute (3)',
      'Missing or insecure Cross-Origin-Embedder-Policy (COEP) header (1)',
      'Missing or insecure Cross-Origin-Opener-Policy (COOP) header (1)',
      'Missing or insecure Cross-Origin-Resource-Policy (CORP) header (1)',
      'Missing Secure Attribute in Encrypted Session (SSL) Cookie (3)'
    ].join('\n'),
    actionPlan: 'Blokir resolusi DNS outbound non-allowlist pada egress proxy CDE, self-host aset JS/CSS (atau sematkan hash SRI sha384), serta injeksikan header COEP/COOP/CORP dan flag cookie Secure; HttpOnly; SameSite=Strict di layer ingress.',
    additionalDoc: 'JIRA-PG-2104 · Target Re-test 11 Des 2026',
    emailPic: 'pg-cde-secops@corp.example',
    discoveredDate: '2026-11-26',
    slaDays: 15,
    remediatedDate: null
  },
  {
    id: 'VA-2026-402',
    quarter: 'Q4',
    fiscalYear: 2026,
    status: 'Closed',
    serviceProduct: 'Payment Gateway',
    assetName: 'Kong Public Payment API Gateway',
    targets: ['https://api-pg.corp.example/v2/', '203.0.113.15:443', '[2001:db8:20::15]:443'],
    critical: 1,
    high: 1,
    medium: 3,
    reportName: 'Report_https__api-pg.corp.example__2026-10-10.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q4/Report_api-pg_2026-10-10.pdf',
    findings: [
      '-Path Normalization Authentication Bypass on Admin Route Prefix (1)',
      'Upstream mTLS Client Certificate Expiry Warning < 30 Days (1)',
      'Missing or insecure Cross-Origin-Resource-Policy (CORP) header (2)',
      'Upstream Error Response Leaks Internal Service Upstream Name (1)'
    ].join('\n'),
    actionPlan: 'Deploy hotfix gateway 3.8.1 dalam 96 jam, rotasi sertifikat mTLS upstream otomatis, dan sanitasi error body di edge.',
    additionalDoc: 'BA-REM-2026-Q4-01 (JIRA-PG-1950)',
    emailPic: 'pg-core-sec@corp.example',
    discoveredDate: '2026-10-10',
    slaDays: 7,
    remediatedDate: '2026-10-14'
  },
  {
    id: 'VA-2026-403',
    quarter: 'Q4',
    fiscalYear: 2026,
    status: 'On Progress',
    serviceProduct: 'Core Settlement & Ledger',
    assetName: 'Statement PDF Renderer & Batch Recon Engine',
    targets: ['https://statement-api.corp.example/v2/render', '198.51.100.48:8443', '198.51.100.49:8443'],
    critical: 1,
    high: 1,
    medium: 3,
    reportName: 'Report_https__statement-api.corp.example__2026-12-03.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q4/Report_statement-api_2026-12-03.pdf',
    findings: [
      '-Sandbox Escape / Arbitrary Code Generation in HTML-to-PDF Engine (1)',
      'Unsafe Binary Object Deserialization on Nightly Recon Queue (1)',
      'Missing or insecure Cross-Origin-Opener-Policy (COOP) header (1)',
      'Cookie with Insecure or Improper or Missing SameSite attribute (2)'
    ].join('\n'),
    actionPlan: 'Isolasi pod PDF renderer dengan seccomp-bpf + network policy deny-all egress, upgrade engine v4.2.5 (staging lulus), dan ganti serializer ke skema JSON.',
    additionalDoc: 'JIRA-SET-640 · Staging Verified',
    emailPic: 'settlement-dev@corp.example',
    discoveredDate: '2026-12-03',
    slaDays: 7,
    remediatedDate: null
  },
  {
    id: 'VA-2026-404',
    quarter: 'Q4',
    fiscalYear: 2026,
    status: 'Open',
    serviceProduct: 'Merchant Portal & API',
    assetName: 'Merchant Mobile BFF GraphQL Gateway',
    targets: ['https://mobile-bff.corp.example/graphql', '203.0.113.72:443', '203.0.113.73:443'],
    critical: 0,
    high: 2,
    medium: 5,
    reportName: 'Report_https__mobile-bff.corp.example__2026-11-18.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q4/Report_mobile-bff_2026-11-18.pdf',
    findings: [
      '-GraphQL Query Batching Brute-Force & Deep Nested DoS (1)',
      'GraphQL Schema Introspection Enabled in Production Environment (1)',
      'Check for SRI (Subresource Integrity) support (2)',
      'Missing Secure Attribute in Encrypted Session (SSL) Cookie (2)',
      'Missing or insecure Cross-Origin-Resource-Policy (CORP) header (1)'
    ].join('\n'),
    actionPlan: 'Nonaktifkan introspection GraphQL di produksi, batasi query depth <= 6 serta batch size <= 5, dan terapkan persisted queries.',
    additionalDoc: 'JIRA-MER-812 · Overdue Escalated',
    emailPic: 'merchant-api@corp.example',
    discoveredDate: '2026-11-18',
    slaDays: 15,
    remediatedDate: null
  },
  {
    id: 'VA-2026-405',
    quarter: 'Q4',
    fiscalYear: 2026,
    status: 'Closed',
    serviceProduct: 'Cloud CDE & Kubernetes',
    assetName: 'CDE Containerd Runtime & KMS Vault Cluster',
    targets: ['198.51.100.64/27', 'https://kms-cde.corp.example:8200'],
    critical: 0,
    high: 1,
    medium: 2,
    reportName: 'Report_kms-cde.corp.example__2026-10-22.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q4/Report_kms-cde_2026-10-22.pdf',
    findings: [
      '-Container Runtime mount_setattr Host Filesystem Access (1)',
      'Secondary Archive KMS Transit Key Rotation > 180 Days (2)'
    ].join('\n'),
    actionPlan: 'Upgrade containerd ke v2.0.4 di seluruh node CDE dan aktifkan jadwal rotasi otomatis kunci KMS setiap 90 hari.',
    additionalDoc: 'BA-REM-2026-Q4-02 (JIRA-INF-1502)',
    emailPic: 'cloud-cde-infra@corp.example',
    discoveredDate: '2026-10-22',
    slaDays: 15,
    remediatedDate: '2026-10-31'
  },
  {
    id: 'VA-2026-406',
    quarter: 'Q4',
    fiscalYear: 2026,
    status: 'On Progress',
    serviceProduct: 'Identity & SSO (IAM)',
    assetName: 'Passkey / WebAuthn Session Broker',
    targets: ['https://passkey-auth.corp.example/', '203.0.113.22:443'],
    critical: 0,
    high: 1,
    medium: 4,
    reportName: 'Report_https__passkey-auth.corp.example__2026-11-29.pdf',
    reportUrl: 'https://docs.corp.example/va-reports/2026-q4/Report_passkey-auth_2026-11-29.pdf',
    findings: [
      '-Refresh Token Not Immediately Revoked Upon RBAC Role Downgrade (1)',
      'Missing or insecure Cross-Origin-Embedder-Policy (COEP) header (1)',
      'Missing or insecure Cross-Origin-Opener-Policy (COOP) header (1)',
      'Cookie with Insecure or Improper or Missing SameSite attribute (2)'
    ].join('\n'),
    actionPlan: 'Integrasikan event bus revokasi token instan saat mutasi klaim peran IAM dan tambahkan header isolasi cross-origin.',
    additionalDoc: 'JIRA-IAM-1205 · PR In Review',
    emailPic: 'iam-lead@corp.example',
    discoveredDate: '2026-11-29',
    slaDays: 15,
    remediatedDate: null
  }
];

/**
 * Return immutable validated baseline dataset.
 */
export function getBaselineDataset() {
  return RAW_BASELINE_ASSESSMENTS.map((item, idx) => {
    const validated = validateVulnerabilityRecord(item, idx + 1);
    if (!validated.ok) {
      throw new Error(`Invalid baseline assessment: ${validated.error}`);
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
 * Evaluate SLA compliance and aging for an asset VA report row.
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
      label: metSla
        ? `Closed ${resolutionDays}h (<= ${record.slaDays}h)`
        : `Closed ${resolutionDays}h (+${resolutionDays - record.slaDays}h SLA)`
    };
  }

  const elapsedDays = diffDays(record.discoveredDate, refDateIso);
  const remainingDays = record.slaDays - elapsedDays;
  const isOverdue = !isAccepted && remainingDays < 0;

  let label = `${remainingDays}h tersisa`;
  if (isAccepted) {
    label = 'Risk Accepted';
  } else if (isOverdue) {
    label = `Overdue ${Math.abs(remainingDays)}h`;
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

function summarizeAssessments(records, refDateIso) {
  const totalAssets = records.length;
  let openAssets = 0;
  let inProgressAssets = 0;
  let closedAssets = 0;
  let acceptedAssets = 0;
  let overdueActiveAssets = 0;
  let slaCompliantAssets = 0;
  let mttrSum = 0;

  let totalFindings = 0;
  let activeFindings = 0;
  let remediatedFindings = 0;
  let acceptedFindings = 0;

  const activeBySeverity = { Critical: 0, High: 0, Medium: 0 };
  const totalBySeverity = { Critical: 0, High: 0, Medium: 0 };

  const uniqueTargetsTotal = new Set();
  const uniqueTargetsActive = new Set();

  for (const rec of records) {
    const sla = evaluateSla(rec, refDateIso);
    const isActive = rec.status === 'open' || rec.status === 'in_progress';
    const rowFindings = rec.critical + rec.high + rec.medium;

    totalFindings += rowFindings;
    totalBySeverity.Critical += rec.critical;
    totalBySeverity.High += rec.high;
    totalBySeverity.Medium += rec.medium;

    for (const t of rec.targets) {
      uniqueTargetsTotal.add(t);
      if (isActive) uniqueTargetsActive.add(t);
    }

    if (rec.status === 'open') openAssets += 1;
    if (rec.status === 'in_progress') inProgressAssets += 1;
    if (rec.status === 'remediated') {
      closedAssets += 1;
      remediatedFindings += rowFindings;
      mttrSum += sla.elapsedDays;
    }
    if (rec.status === 'risk_accepted') {
      acceptedAssets += 1;
      acceptedFindings += rowFindings;
    }

    if (isActive) {
      activeFindings += rowFindings;
      activeBySeverity.Critical += rec.critical;
      activeBySeverity.High += rec.high;
      activeBySeverity.Medium += rec.medium;
      if (sla.isOverdue) overdueActiveAssets += 1;
    }

    if (sla.metSla) {
      slaCompliantAssets += 1;
    }
  }

  const activeAssets = openAssets + inProgressAssets;
  const actionableFindings = totalFindings - acceptedFindings;
  const remediationRate = actionableFindings > 0
    ? Math.round((remediatedFindings / actionableFindings) * 1000) / 10
    : 100;
  const mttrDays = closedAssets > 0
    ? Math.round((mttrSum / closedAssets) * 10) / 10
    : 0;
  const slaComplianceRate = totalAssets > 0
    ? Math.round((slaCompliantAssets / totalAssets) * 1000) / 10
    : 100;

  return {
    totalAssets,
    activeAssets,
    openAssets,
    inProgressAssets,
    closedAssets,
    acceptedAssets,
    overdueActiveAssets,
    totalFindings,
    activeFindings,
    remediatedFindings,
    acceptedFindings,
    remediationRate,
    mttrDays,
    slaComplianceRate,
    activeBySeverity,
    totalBySeverity,
    uniqueTargetsTotal: uniqueTargetsTotal.size,
    uniqueTargetsActive: uniqueTargetsActive.size
  };
}

/**
 * Compute complete quarterly VA dashboard analytics, QoQ comparisons, service & finding breakdowns.
 */
export function computeDashboardAnalytics(allRecords, selectedQuarter = 'Q4', selectedService = 'ALL', refDateIso = REFERENCE_DATE_ISO) {
  const serviceScoped = selectedService === 'ALL'
    ? allRecords
    : allRecords.filter((r) => r.serviceProduct === selectedService);

  const quarterScoped = selectedQuarter === 'ALL'
    ? serviceScoped
    : serviceScoped.filter((r) => r.quarter === selectedQuarter);

  const current = summarizeAssessments(quarterScoped, refDateIso);

  // Quarter-over-Quarter (QoQ) baseline
  let previousQuarter = null;
  let previous = null;
  const qIdx = ALLOWED_QUARTERS.indexOf(selectedQuarter);
  if (qIdx > 0) {
    previousQuarter = ALLOWED_QUARTERS[qIdx - 1];
    previous = summarizeAssessments(
      serviceScoped.filter((r) => r.quarter === previousQuarter),
      refDateIso
    );
  }

  // Quarterly Trend Series (Q1..Q4) based on finding counts (Critical + High + Medium)
  let cumulativeBacklog = 0;
  const quarterlySeries = ALLOWED_QUARTERS.map((q) => {
    const qRecs = serviceScoped.filter((r) => r.quarter === q);
    const stats = summarizeAssessments(qRecs, refDateIso);
    cumulativeBacklog += stats.activeFindings;
    return {
      quarter: q,
      discovered: stats.totalFindings,
      remediated: stats.remediatedFindings,
      activeInQuarter: stats.activeFindings,
      cumulativeBacklog,
      totalAssets: stats.totalAssets,
      mttrDays: stats.mttrDays,
      slaComplianceRate: stats.slaComplianceRate
    };
  });

  // Severity Breakdown (Critical, High, Medium counts across Closed / On-Track / Overdue / Accepted)
  const severityBreakdown = ALLOWED_SEVERITIES.map((sev) => {
    const prop = sev.toLowerCase();
    let remediated = 0;
    let onTrackActive = 0;
    let overdueActive = 0;
    let accepted = 0;
    let mttrSum = 0;
    let closedRowsWithSev = 0;

    for (const r of quarterScoped) {
      const count = r[prop] || 0;
      if (count === 0) continue;
      const sla = evaluateSla(r, refDateIso);
      if (r.status === 'remediated') {
        remediated += count;
        mttrSum += sla.elapsedDays;
        closedRowsWithSev += 1;
      } else if (r.status === 'risk_accepted') {
        accepted += count;
      } else if (sla.isOverdue) {
        overdueActive += count;
      } else {
        onTrackActive += count;
      }
    }

    const total = remediated + onTrackActive + overdueActive + accepted;
    return {
      severity: sev,
      total,
      remediated,
      onTrackActive,
      overdueActive,
      accepted,
      mttrDays: closedRowsWithSev > 0 ? Math.round((mttrSum / closedRowsWithSev) * 10) / 10 : null,
      slaTargetDays: defaultSlaDaysForSeverity(sev)
    };
  });

  // Services / Product Exposure Breakdown (dynamic discovery of any imported custom services too!)
  const serviceNames = Array.from(
    new Set([
      ...ALLOWED_SERVICES,
      ...allRecords.map((r) => r.serviceProduct)
    ])
  );

  const baseForServices = selectedQuarter === 'ALL'
    ? allRecords
    : allRecords.filter((r) => r.quarter === selectedQuarter);

  const serviceBreakdown = serviceNames
    .map((svc) => {
      const svcRecs = baseForServices.filter((r) => r.serviceProduct === svc);
      const stats = summarizeAssessments(svcRecs, refDateIso);
      return {
        serviceProduct: svc,
        totalAssets: stats.totalAssets,
        activeAssets: stats.activeAssets,
        totalFindings: stats.totalFindings,
        activeFindings: stats.activeFindings,
        remediatedFindings: stats.remediatedFindings,
        criticalActive: stats.activeBySeverity.Critical,
        highActive: stats.activeBySeverity.High,
        mediumActive: stats.activeBySeverity.Medium,
        criticalTotal: stats.totalBySeverity.Critical,
        highTotal: stats.totalBySeverity.High,
        mediumTotal: stats.totalBySeverity.Medium,
        remediationRate: stats.remediationRate
      };
    })
    .filter((item) => item.totalAssets > 0)
    .sort((a, b) => (b.activeFindings - a.activeFindings) || (b.totalFindings - a.totalFindings));

  // Top Recurring Vulnerability Findings from multiline "Vulnerability" column
  const findingMap = new Map();
  for (const r of quarterScoped) {
    const isActive = r.status === 'open' || r.status === 'in_progress';
    for (const f of r.findings) {
      const key = f.title.toLowerCase();
      const entry = findingMap.get(key) || {
        title: f.title,
        totalInstances: 0,
        activeInstances: 0,
        affectedAssets: 0
      };
      entry.totalInstances += f.instances;
      if (isActive) entry.activeInstances += f.instances;
      entry.affectedAssets += 1;
      findingMap.set(key, entry);
    }
  }
  const topFindings = Array.from(findingMap.values())
    .sort((a, b) => (b.activeInstances - a.activeInstances) || (b.totalInstances - a.totalInstances))
    .slice(0, 6);

  // Top Exposed IP Address / URL Targets
  const targetMap = new Map();
  for (const r of quarterScoped) {
    const isActive = r.status === 'open' || r.status === 'in_progress';
    for (const t of r.targets) {
      const entry = targetMap.get(t) || {
        target: t,
        assetName: r.assetName,
        serviceProduct: r.serviceProduct,
        totalFindings: 0,
        activeFindings: 0,
        criticalHighActive: 0
      };
      entry.totalFindings += r.totalFindings;
      if (isActive) {
        entry.activeFindings += r.totalFindings;
        entry.criticalHighActive += r.critical + r.high;
      }
      targetMap.set(t, entry);
    }
  }
  const topTargets = Array.from(targetMap.values())
    .sort((a, b) => (b.criticalHighActive - a.criticalHighActive) || (b.activeFindings - a.activeFindings) || (b.totalFindings - a.totalFindings))
    .slice(0, 5);

  return {
    scopedRecords: quarterScoped,
    allServiceNames: serviceNames,
    current,
    previousQuarter,
    previous,
    quarterlySeries,
    severityBreakdown,
    serviceBreakdown,
    topFindings,
    topTargets
  };
}
