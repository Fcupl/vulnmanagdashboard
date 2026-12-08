#!/usr/bin/env node
/**
 * Automated Static Application Security Testing (SAST) & Unit Verification Gate
 * Executed locally and inside GitHub Actions before deploying to GitHub Pages.
 */

import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';

import {
  computeSha256Hex,
  escapeCsvCell,
  isValidIpTarget,
  maskEmailDisplay,
  maskTargetDisplay,
  parseCsvSafe,
  parseExcelTsvSafe,
  parseFindingsList,
  safeJsonParse,
  sanitizeHttpsDocUrl,
  sanitizeTargetEntry,
  validateVulnerabilityRecord
} from '../js/security.js';
import { computeDashboardAnalytics, getBaselineDataset } from '../js/data.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..');

const failures = [];
function pass(msg) {
  console.log(`  [PASS] ${msg}`);
}
function fail(msg) {
  console.error(`  [FAIL] ${msg}`);
  failures.push(msg);
}

console.log('=== 1. Verifikasi Kebijakan CSP & Security Meta Tags ===');
for (const htmlFile of ['index.html', '404.html']) {
  const fullPath = path.join(ROOT_DIR, htmlFile);
  const content = fs.readFileSync(fullPath, 'utf8');

  const cspMatch = content.match(/<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"/i);
  if (!cspMatch) {
    fail(`${htmlFile}: Meta tag Content-Security-Policy tidak ditemukan.`);
  } else {
    const csp = cspMatch[1];
    const requiredDirectives = [
      "default-src 'none'",
      "style-src 'self'",
      "font-src 'self'",
      "base-uri 'none'",
      "form-action 'none'",
      "object-src 'none'"
    ];
    for (const dir of requiredDirectives) {
      if (!csp.includes(dir)) {
        fail(`${htmlFile}: CSP kehilangan direktif wajib "${dir}".`);
      }
    }
    if (csp.includes('unsafe-inline') || csp.includes('unsafe-eval')) {
      fail(`${htmlFile}: CSP memuat unsafe-inline atau unsafe-eval.`);
    }
    if (/https?:\/\//i.test(csp)) {
      fail(`${htmlFile}: CSP memuat origin pihak ketiga eksternal.`);
    }
    pass(`${htmlFile}: Strict CSP ('self', zero unsafe-inline/eval, zero external CDN) terverifikasi.`);
  }

  if (!/<meta\s+name="referrer"\s+content="no-referrer"/i.test(content)) {
    fail(`${htmlFile}: Meta Referrer-Policy "no-referrer" tidak ditemukan.`);
  } else {
    pass(`${htmlFile}: Meta Referrer-Policy "no-referrer" aktif.`);
  }

  if (/\son[a-z]+\s*=/i.test(content)) {
    fail(`${htmlFile}: Ditemukan atribut inline event handler (on*=).`);
  }
  if (/\sstyle\s*=/i.test(content)) {
    fail(`${htmlFile}: Ditemukan atribut inline style="..." yang melanggar style-src 'self'.`);
  }
}

console.log('\n=== 2. Pemindaian SAST: Dangerous DOM Sinks, Kredensial & Data Sensitif Publik ===');
const jsFiles = ['js/security.js', 'js/data.js', 'js/charts.js', 'js/app.js'];
const forbiddenJsPatterns = [
  { name: 'innerHTML sink', re: /\.innerHTML\b/ },
  { name: 'outerHTML sink', re: /\.outerHTML\b/ },
  { name: 'insertAdjacentHTML sink', re: /\.insertAdjacentHTML\b/ },
  { name: 'document.write sink', re: /\bdocument\.write\s*\(/ },
  { name: 'eval() execution', re: /\beval\s*\(/ },
  { name: 'Function constructor', re: /\bnew\s+Function\s*\(/ },
  { name: 'CSSOM inline .style mutation', re: /\.style\.[a-zA-Z]+\s*=/ }
];

for (const relFile of jsFiles) {
  const src = fs.readFileSync(path.join(ROOT_DIR, relFile), 'utf8');
  let clean = true;
  for (const rule of forbiddenJsPatterns) {
    if (rule.re.test(src)) {
      fail(`${relFile}: Terdeteksi pola berisiko "${rule.name}".`);
      clean = false;
    }
  }
  if (clean) {
    pass(`${relFile}: Bebas dari sink XSS dan mutasi inline style.`);
  }
}

const secretPatterns = [
  { name: 'Private Key Header', re: /-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ },
  { name: 'GitHub Personal Access Token', re: /\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,})\b/ },
  { name: 'AWS Access Key ID', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: 'Slack Token', re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/ },
  { name: 'Unsanitized OneDrive Share Token', re: /\bonedrived=w[0-9a-f]{16,}\b/i }
];

function walkFiles(dir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === '.git' || entry.name === 'node_modules' || entry.name === 'security-audit.mjs') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, acc);
    } else if (!full.endsWith('.woff2')) {
      acc.push(full);
    }
  }
  return acc;
}

let secretFound = false;
for (const filePath of walkFiles(ROOT_DIR)) {
  const text = fs.readFileSync(filePath, 'utf8');
  for (const pat of secretPatterns) {
    if (pat.re.test(text)) {
      fail(`${path.relative(ROOT_DIR, filePath)}: Terdeteksi indikasi rahasia/token (${pat.name}).`);
      secretFound = true;
    }
  }
}
if (!secretFound) {
  pass('Pemindaian rahasia & sanitasi data publik: 0 kebocoran token, private key, atau tautan cloud privat.');
}

console.log('\n=== 3. Pengujian Unit Kontrol Keamanan (AppSec Unit Tests) ===');

// Test A: OWASP CSV Formula Injection Defense (including leading hyphen "-ADNS Blind SSRF (1)")
assert.equal(escapeCsvCell('-ADNS Blind SSRF (1)'), `"'-ADNS Blind SSRF (1)"`);
assert.equal(escapeCsvCell("=cmd|' /C calc'!A0"), `"'=cmd|' /C calc'!A0"`);
assert.equal(escapeCsvCell('+SUM(A1:A2)'), `"'+SUM(A1:A2)"`);
assert.equal(escapeCsvCell('@IMPORTXML("http://evil")'), `"'@IMPORTXML(""http://evil"")"`);
assert.equal(escapeCsvCell('  =HYPERLINK("http://evil")'), `"'  =HYPERLINK(""http://evil"")"`);
assert.equal(escapeCsvCell('Payment Gateway'), '"Payment Gateway"');
pass('OWASP CSV Formula Injection neutralization (-ADNS..., =, +, @, leading whitespace) terverifikasi.');

// Test B: Prototype Pollution Defense
const maliciousJson = '{"assetName":"Test","__proto__":{"polluted":true},"constructor":{"prototype":{"polluted2":true}}}';
const parsedObj = safeJsonParse(maliciousJson);
assert.equal(({}).polluted, undefined);
assert.equal(({}).polluted2, undefined);
assert.equal(Object.prototype.hasOwnProperty.call(parsedObj, '__proto__'), false);
pass('Proteksi Prototype Pollution pada JSON parser (__proto__, constructor, prototype) terverifikasi.');

// Test C: IP Address / URL Target Validation & Scheme Blocking
assert.equal(isValidIpTarget('203.0.113.14:443'), true);
assert.equal(isValidIpTarget('198.51.100.64/27'), true);
assert.equal(isValidIpTarget('[2001:db8:20::15]:443'), true);
assert.equal(isValidIpTarget('999.999.1.1'), false);
assert.equal(sanitizeTargetEntry('https://pg-cde-report.corp.example/'), 'https://pg-cde-report.corp.example/');
assert.equal(sanitizeTargetEntry('javascript:alert(document.domain)'), null);
assert.equal(sanitizeTargetEntry('data:text/html,<script>alert(1)</script>'), null);
assert.equal(sanitizeTargetEntry('file:///etc/passwd'), null);
assert.equal(sanitizeHttpsDocUrl('http://docs.corp.example/report.pdf'), null);
assert.equal(sanitizeHttpsDocUrl('https://user:secret@docs.corp.example/report.pdf'), 'https://docs.corp.example/report.pdf');
pass('Validasi IP Address / CIDR / Port & URL Endpoint (blokir javascript:, data:, file:, HTTP downgrade, embedded creds) terverifikasi.');

// Test D: Privacy / Screen-Share Redaction Helpers
assert.equal(maskTargetDisplay('203.0.113.14:443'), '203.0.xxx.xxx:443');
assert.match(maskTargetDisplay('https://pg-cde-report.corp.example/v2/report'), /^https:\/\/pg\*\*\*\.corp\.example\/\*\*\*\/report$/);
assert.equal(maskEmailDisplay('pg-cde-secops@corp.example'), 'pg***@***.example');
pass('Mode privasi redaksi layar (masking IP, URL, dan Email_PIC) terverifikasi.');

// Test E: Direct Excel 2-Row Merged Header + Multiline Alt+Enter TSV Parser
const excelTsvSample = [
  'No\tStatus\tServices / Product\tAsset Name\tIP Address / URL\tVulnerability\t\t\tLink Report\tVulnerability\tAction Plan\tDoc Tambahan\tEmail_PIC',
  '\t\t\t\t\tCritical\tHigh\tMedium\t\t\t\t\t',
  '1\tOpen\tPayment Gateway\tCDE Reporting / PG Cloud CDE\thttps://pg-cde.corp.example/\t0\t1\t12\tReport_pg-cde_2026-11-26.pdf\t"-ADNS Blind SSRF (1)\nCheck for SRI (Subresource Integrity) support (3)\nCookie with Insecure or Improper or Missing SameSite attribute (3)"\tPasang header COEP/COOP/CORP & flag cookie Secure\tJIRA-PG-2104\tpg-sec@corp.example'
].join('\r\n');

const tsvRecords = parseExcelTsvSafe(excelTsvSample, 'Q4');
assert.equal(tsvRecords.length, 1);
const validatedTsv = validateVulnerabilityRecord(tsvRecords[0], 1);
assert.equal(validatedTsv.ok, true);
assert.equal(validatedTsv.value.high, 1);
assert.equal(validatedTsv.value.medium, 12);
assert.equal(validatedTsv.value.findings.length, 3);
assert.equal(validatedTsv.value.findings[0].title, 'ADNS Blind SSRF');
assert.equal(validatedTsv.value.findings[1].instances, 3);
pass('Parser Copy-Paste Excel TSV (header 2-baris merged + sel multiline Alt+Enter) terverifikasi.');

// Test F: CSV Round-Trip & Baseline Analytics Integrity
const parsedFindings = parseFindingsList('-ADNS Blind SSRF (1)\nMissing Secure Cookie (3)');
assert.equal(parsedFindings.length, 2);

const csvSample = [
  'No,Status,Services / Product,Asset Name,IP Address / URL,Critical,High,Medium,Link Report,Vulnerability,Action Plan,Doc Tambahan,Email_PIC',
  '"1","Open","Payment Gateway","PG Gateway","203.0.113.14:443","0","1","3","Report_2026-11-26.pdf","\' -ADNS Blind SSRF (1)","Patch segera","JIRA-1","sec@corp.example"'
].join('\r\n');
const parsedCsv = parseCsvSafe(csvSample, 'Q4');
assert.equal(parsedCsv.length, 1);
assert.equal(validateVulnerabilityRecord(parsedCsv[0], 1).ok, true);

const baseline = getBaselineDataset();
assert.equal(baseline.length, 24);
const q4Analytics = computeDashboardAnalytics(baseline, 'Q4', 'ALL');
assert.equal(q4Analytics.current.totalAssets, 6);
assert.equal(q4Analytics.previousQuarter, 'Q3');

const digest = await computeSha256Hex(JSON.stringify(baseline));
assert.match(digest, /^[a-f0-9]{64}$/);
pass(`Integritas dataset baseline FY 2026 (${baseline.length} baris VA) & Web Crypto SHA-256 (${digest.slice(0, 16)}…) terverifikasi.`);

if (failures.length > 0) {
  console.error(`\nAudit Keamanan GAGAL dengan ${failures.length} temuan.`);
  process.exit(1);
}

console.log('\nAudit Keamanan LULUS 100% tanpa pelanggaran.');
