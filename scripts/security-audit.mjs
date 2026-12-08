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
  parseCsvSafe,
  safeJsonParse,
  sanitizeExternalUrl,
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

console.log('\n=== 2. Pemindaian SAST: Dangerous DOM Sinks & Rahasia / Kredensial ===');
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
  { name: 'Slack Token', re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/ }
];

function walkFiles(dir, acc = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === '.git' || entry.name === 'node_modules') continue;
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
      fail(`${path.relative(ROOT_DIR, filePath)}: Terdeteksi indikasi rahasia (${pat.name}).`);
      secretFound = true;
    }
  }
}
if (!secretFound) {
  pass('Pemindaian rahasia/kredensial: 0 kebocoran token atau private key pada repositori.');
}

console.log('\n=== 3. Pengujian Unit Kontrol Keamanan (AppSec Unit Tests) ===');

// Test A: OWASP CSV Formula Injection Defense
assert.equal(escapeCsvCell("=cmd|' /C calc'!A0"), `"'=cmd|' /C calc'!A0"`);
assert.equal(escapeCsvCell('+SUM(A1:A2)'), `"'+SUM(A1:A2)"`);
assert.equal(escapeCsvCell('-2+3+cmd'), `"'-2+3+cmd"`);
assert.equal(escapeCsvCell('@IMPORTXML("http://evil")'), `"'@IMPORTXML(""http://evil"")"`);
assert.equal(escapeCsvCell('  =HYPERLINK("http://evil")'), `"'  =HYPERLINK(""http://evil"")"`);
assert.equal(escapeCsvCell('CVE-2026-33107'), '"CVE-2026-33107"');
pass('OWASP CSV Formula Injection neutralization (=, +, -, @, leading whitespace) terverifikasi.');

// Test B: Prototype Pollution Defense
const maliciousJson = '{"cve":"CVE-2026-99999","__proto__":{"polluted":true},"constructor":{"prototype":{"polluted2":true}}}';
const parsedObj = safeJsonParse(maliciousJson);
assert.equal(({}).polluted, undefined);
assert.equal(({}).polluted2, undefined);
assert.equal(Object.prototype.hasOwnProperty.call(parsedObj, '__proto__'), false);
pass('Proteksi Prototype Pollution pada JSON parser (__proto__, constructor, prototype) terverifikasi.');

// Test C: Strict Schema Validation Boundary
assert.equal(validateVulnerabilityRecord({ cve: 'INVALID-ID', title: 'Test', quarter: 'Q1', cvss: 5, discoveredDate: '2026-01-01' }).ok, false);
assert.equal(validateVulnerabilityRecord({ cve: 'CVE-2026-1000', title: 'Valid Title', quarter: 'Q5', cvss: 5, discoveredDate: '2026-01-01' }).ok, false);
assert.equal(validateVulnerabilityRecord({ cve: 'CVE-2026-1000', title: 'Valid Title', quarter: 'Q1', cvss: 11.2, discoveredDate: '2026-01-01' }).ok, false);
assert.equal(validateVulnerabilityRecord({ cve: 'CVE-2026-1000', title: 'Valid Title', quarter: 'Q1', cvss: 7.5, discoveredDate: '2026-02-30' }).ok, false);
assert.equal(
  validateVulnerabilityRecord({
    cve: 'CVE-2026-1000',
    title: 'Valid Title',
    quarter: 'Q1',
    cvss: 7.5,
    status: 'remediated',
    discoveredDate: '2026-03-10',
    remediatedDate: '2026-03-05'
  }).ok,
  false
);
pass('Validasi skema ketat (format CVE, batas CVSS, kalender tanggal, kronologi remediasi) terverifikasi.');

// Test D: Safe External URL Allowlist
assert.equal(sanitizeExternalUrl('javascript:alert(1)'), null);
assert.equal(sanitizeExternalUrl('data:text/html,<script>alert(1)</script>'), null);
assert.equal(sanitizeExternalUrl('http://nvd.nist.gov/vuln/detail/CVE-2026-1000'), null);
assert.equal(sanitizeExternalUrl('https://evil.example.com/CVE-2026-1000'), null);
assert.equal(
  sanitizeExternalUrl('https://nvd.nist.gov/vuln/detail/CVE-2026-33107'),
  'https://nvd.nist.gov/vuln/detail/CVE-2026-33107'
);
pass('Allowlist URL eksternal HTTPS (blokir javascript:, data:, HTTP downgrade, untrusted domain) terverifikasi.');

// Test E: CSV Round-Trip & Baseline Analytics Integrity
const csvSample = [
  'cve,title,quarter,fiscalYear,cvss,epss,kev,cwe,cweName,assetDomain,assetName,owner,status,discoveredDate,slaDays,remediatedDate,remediationPlan',
  '"CVE-2026-40100","\'=Suspicious Formula Title Test","Q4","2026","8.5","0.45","false","CWE-20","Improper Input Validation","Production Cloud","api-gw-01","SecOps","open","2026-12-01","15","","Patch segera"'
].join('\r\n');
const parsedCsv = parseCsvSafe(csvSample);
assert.equal(parsedCsv.length, 1);
const validatedCsvRec = validateVulnerabilityRecord(parsedCsv[0], 1);
assert.equal(validatedCsvRec.ok, true);

const baseline = getBaselineDataset();
assert.ok(baseline.length >= 40, 'Dataset baseline harus memuat data lintas Q1-Q4 2026');
const q4Analytics = computeDashboardAnalytics(baseline, 'Q4', 'ALL');
assert.ok(q4Analytics.current.total > 0);
assert.equal(q4Analytics.previousQuarter, 'Q3');

const digest = await computeSha256Hex(JSON.stringify(baseline));
assert.match(digest, /^[a-f0-9]{64}$/);
pass(`Integritas dataset baseline FY 2026 (${baseline.length} temuan) & Web Crypto SHA-256 (${digest.slice(0, 16)}…) terverifikasi.`);

if (failures.length > 0) {
  console.error(`\nAudit Keamanan GAGAL dengan ${failures.length} temuan.`);
  process.exit(1);
}

console.log('\nAudit Keamanan LULUS 100% tanpa pelanggaran.');
