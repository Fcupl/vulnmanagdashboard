/**
 * Application Security Core Module (AppSec Hardening)
 * - Safe DOM/SVG construction (Zero innerHTML, Zero inline styles, Zero inline event attributes)
 * - Prototype-pollution-safe JSON parsing
 * - Strict schema validation & sanitization for vulnerability records
 * - OWASP CSV Formula Injection neutralization & RFC-4180 bounded CSV parser
 * - Web Crypto API SHA-256 cryptographic dataset integrity hashing
 * - Untrusted-boundary localStorage wrapper
 */

const SVG_NS = 'http://www.w3.org/2000/svg';

export const MAX_IMPORT_BYTES = 2 * 1024 * 1024; // 2 MB DoS ceiling
export const MAX_IMPORT_RECORDS = 2000;

export const ALLOWED_QUARTERS = Object.freeze(['Q1', 'Q2', 'Q3', 'Q4']);
export const ALLOWED_SEVERITIES = Object.freeze(['Critical', 'High', 'Medium', 'Low']);
export const ALLOWED_STATUSES = Object.freeze(['open', 'in_progress', 'remediated', 'risk_accepted']);
export const ALLOWED_DOMAINS = Object.freeze([
  'Production Cloud',
  'Core API & Microservices',
  'Container & Kubernetes',
  'Identity & Endpoint',
  'Data & Storage'
]);

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const DANGEROUS_CSV_PREFIX = /^[=+\-@\t\r]/;
const CONTROL_CHARS_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;
const CVE_ID_RE = /^(CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|INTERNAL-\d{4}-\d{3,5})$/i;
const CWE_ID_RE = /^CWE-\d{1,4}$/i;
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

/**
 * Strip ASCII control characters and bound string length.
 */
export function sanitizePlainText(input, maxLen = 200) {
  if (input === null || input === undefined) return '';
  const cleaned = String(input)
    .replace(CONTROL_CHARS_RE, '')
    .trim();
  return cleaned.slice(0, maxLen);
}

/**
 * Validate external reference URLs strictly against HTTPS allowlist.
 */
export function sanitizeExternalUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return null;
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'https:') return null;
    const allowedHosts = new Set([
      'nvd.nist.gov',
      'www.cisa.gov',
      'cwe.mitre.org',
      'www.first.org',
      'github.com'
    ]);
    if (!allowedHosts.has(parsed.hostname)) return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

/**
 * Build canonical NVD or GitHub Advisory reference link for a verified identifier.
 */
export function buildAdvisoryUrl(cveId) {
  const clean = sanitizePlainText(cveId, 40).toUpperCase();
  if (/^CVE-\d{4}-\d{4,7}$/.test(clean)) {
    return `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(clean)}`;
  }
  if (/^GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(clean)) {
    return `https://github.com/advisories/${encodeURIComponent(clean.toLowerCase())}`;
  }
  return null;
}

/**
 * Safe HTML DOM element factory.
 * Rejects inline event handlers (on*) and inline style attributes to uphold strict CSP.
 */
export function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  applySafeAttributes(node, attrs, false);
  appendSafeChildren(node, children);
  return node;
}

/**
 * Safe SVG DOM element factory using createElementNS.
 */
export function svgEl(tag, attrs = {}, children = []) {
  const node = document.createElementNS(SVG_NS, tag);
  applySafeAttributes(node, attrs, true);
  appendSafeChildren(node, children);
  return node;
}

function applySafeAttributes(node, attrs, isSvg) {
  if (!attrs || typeof attrs !== 'object') return;
  for (const [key, value] of Object.entries(attrs)) {
    if (value === null || value === undefined || value === false) continue;
    const lower = key.toLowerCase();

    // Enforce zero inline scripts and zero inline CSS attributes
    if (lower.startsWith('on') || lower === 'style' || lower === 'srcdoc') {
      throw new Error(`Security policy blocked unsafe attribute: ${key}`);
    }

    if (key === 'className') {
      if (isSvg) {
        node.setAttribute('class', String(value));
      } else {
        node.className = String(value);
      }
      continue;
    }

    if (key === 'dataset' && typeof value === 'object') {
      for (const [dKey, dVal] of Object.entries(value)) {
        if (dVal !== undefined && dVal !== null) {
          node.dataset[dKey] = String(dVal);
        }
      }
      continue;
    }

    if (lower === 'href' || lower === 'src') {
      const strVal = String(value).trim();
      const isRelativeAnchor = strVal.startsWith('#') || strVal.startsWith('./');
      const safeExt = sanitizeExternalUrl(strVal);
      if (!isRelativeAnchor && !safeExt) {
        continue;
      }
      node.setAttribute(key, isRelativeAnchor ? strVal : safeExt);
      if (lower === 'href' && safeExt && !isSvg) {
        node.setAttribute('target', '_blank');
        node.setAttribute('rel', 'noopener noreferrer');
      }
      continue;
    }

    if (!isSvg && (key === 'checked' || key === 'disabled' || key === 'selected' || key === 'hidden' || key === 'required')) {
      node[key] = Boolean(value);
      continue;
    }

    if (!isSvg && key === 'value') {
      node.value = String(value);
      continue;
    }

    node.setAttribute(key, value === true ? '' : String(value));
  }
}

function appendSafeChildren(node, children) {
  const list = Array.isArray(children) ? children : [children];
  for (const child of list) {
    if (child === null || child === undefined || child === false) continue;
    if (child instanceof Node) {
      node.appendChild(child);
    } else {
      node.appendChild(document.createTextNode(String(child)));
    }
  }
}

/**
 * Safely clear all children of a DOM container without innerHTML = ''.
 */
export function clearNode(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

/**
 * Parse JSON while stripping prototype-pollution vectors (__proto__, constructor, prototype).
 */
export function safeJsonParse(rawText, maxBytes = MAX_IMPORT_BYTES) {
  if (typeof rawText !== 'string') {
    throw new Error('Payload JSON harus berupa teks.');
  }
  if (rawText.length > maxBytes) {
    throw new Error(`Ukuran payload melebihi batas aman (${Math.round(maxBytes / 1024)} KB).`);
  }
  return JSON.parse(rawText, (key, value) => {
    if (FORBIDDEN_KEYS.has(key)) {
      return undefined;
    }
    return value;
  });
}

/**
 * Derive CVSS v3.1 severity band from numeric score.
 */
export function deriveSeverityFromCvss(score) {
  if (score >= 9.0) return 'Critical';
  if (score >= 7.0) return 'High';
  if (score >= 4.0) return 'Medium';
  return 'Low';
}

/**
 * Default enterprise SLA window (in days) per severity band.
 */
export function defaultSlaDaysForSeverity(severity) {
  switch (severity) {
    case 'Critical': return 7;
    case 'High': return 15;
    case 'Medium': return 30;
    default: return 90;
  }
}

function isValidCalendarDate(isoStr) {
  if (!ISO_DATE_RE.test(isoStr)) return false;
  const [y, m, d] = isoStr.split('-').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  return (
    dt.getUTCFullYear() === y &&
    dt.getUTCMonth() === m - 1 &&
    dt.getUTCDate() === d
  );
}

/**
 * Validate and normalize an untrusted vulnerability record object.
 * Returns { ok: true, value } or { ok: false, error }.
 */
export function validateVulnerabilityRecord(raw, fallbackIndex = 1) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, error: `Baris #${fallbackIndex}: format objek tidak valid.` };
  }

  const cveRaw = sanitizePlainText(raw.cve, 40).toUpperCase();
  if (!CVE_ID_RE.test(cveRaw)) {
    return {
      ok: false,
      error: `Baris #${fallbackIndex}: ID kerentanan "${cveRaw || '(kosong)'}" tidak sesuai format CVE-YYYY-NNNN / GHSA / INTERNAL.`
    };
  }

  const title = sanitizePlainText(raw.title, 160);
  if (title.length < 4) {
    return { ok: false, error: `Baris #${fallbackIndex} (${cveRaw}): judul temuan minimal 4 karakter.` };
  }

  const quarter = sanitizePlainText(raw.quarter, 4).toUpperCase();
  if (!ALLOWED_QUARTERS.includes(quarter)) {
    return { ok: false, error: `Baris #${fallbackIndex} (${cveRaw}): kuartal harus Q1, Q2, Q3, atau Q4.` };
  }

  const fiscalYearNum = Number.parseInt(String(raw.fiscalYear ?? 2026), 10);
  if (!Number.isInteger(fiscalYearNum) || fiscalYearNum < 2024 || fiscalYearNum > 2030) {
    return { ok: false, error: `Baris #${fallbackIndex} (${cveRaw}): tahun fiskal harus antara 2024–2030.` };
  }

  const cvssNum = Number.parseFloat(String(raw.cvss));
  if (!Number.isFinite(cvssNum) || cvssNum < 0.1 || cvssNum > 10.0) {
    return { ok: false, error: `Baris #${fallbackIndex} (${cveRaw}): skor CVSS harus bernilai 0.1–10.0.` };
  }
  const cvss = Math.round(cvssNum * 10) / 10;

  const rawSeverity = sanitizePlainText(raw.severity, 16);
  const severity = ALLOWED_SEVERITIES.includes(rawSeverity)
    ? rawSeverity
    : deriveSeverityFromCvss(cvss);

  const epssRaw = raw.epss !== undefined && raw.epss !== '' ? Number.parseFloat(String(raw.epss)) : 0.1;
  if (!Number.isFinite(epssRaw) || epssRaw < 0 || epssRaw > 1) {
    return { ok: false, error: `Baris #${fallbackIndex} (${cveRaw}): nilai EPSS harus berada pada rentang 0.00–1.00.` };
  }
  const epss = Math.round(epssRaw * 1000) / 1000;

  const kev = raw.kev === true || String(raw.kev).toLowerCase() === 'true' || String(raw.kev) === '1';

  const cweRaw = sanitizePlainText(raw.cwe || 'CWE-200', 16).toUpperCase();
  const cwe = CWE_ID_RE.test(cweRaw) ? cweRaw : 'CWE-200';
  const cweName = sanitizePlainText(raw.cweName || 'Security Weakness', 80);

  const domainCandidate = sanitizePlainText(raw.assetDomain, 50);
  const assetDomain = ALLOWED_DOMAINS.includes(domainCandidate)
    ? domainCandidate
    : ALLOWED_DOMAINS[0];

  const assetName = sanitizePlainText(raw.assetName || 'unassigned-asset', 90);
  const owner = sanitizePlainText(raw.owner || 'SecOps Team', 60);

  const statusCandidate = sanitizePlainText(raw.status || 'open', 24).toLowerCase();
  if (!ALLOWED_STATUSES.includes(statusCandidate)) {
    return { ok: false, error: `Baris #${fallbackIndex} (${cveRaw}): status "${statusCandidate}" tidak dikenali.` };
  }

  const discoveredDate = sanitizePlainText(raw.discoveredDate, 10);
  if (!isValidCalendarDate(discoveredDate)) {
    return { ok: false, error: `Baris #${fallbackIndex} (${cveRaw}): tanggal temuan "${discoveredDate}" tidak valid (YYYY-MM-DD).` };
  }

  const slaDaysInput = raw.slaDays !== undefined && raw.slaDays !== ''
    ? Number.parseInt(String(raw.slaDays), 10)
    : defaultSlaDaysForSeverity(severity);
  const slaDays = Number.isInteger(slaDaysInput) && slaDaysInput >= 1 && slaDaysInput <= 365
    ? slaDaysInput
    : defaultSlaDaysForSeverity(severity);

  let remediatedDate = null;
  if (raw.remediatedDate && String(raw.remediatedDate).trim() !== '') {
    const candidateRemDate = sanitizePlainText(raw.remediatedDate, 10);
    if (!isValidCalendarDate(candidateRemDate)) {
      return { ok: false, error: `Baris #${fallbackIndex} (${cveRaw}): tanggal remediasi "${candidateRemDate}" tidak valid.` };
    }
    if (candidateRemDate < discoveredDate) {
      return { ok: false, error: `Baris #${fallbackIndex} (${cveRaw}): tanggal remediasi tidak boleh mendahului tanggal temuan.` };
    }
    remediatedDate = candidateRemDate;
  }

  if (statusCandidate === 'remediated' && !remediatedDate) {
    remediatedDate = discoveredDate;
  }

  const idCandidate = sanitizePlainText(raw.id, 32);
  const id = /^VULN-\d{4}-\d{3,5}$/.test(idCandidate)
    ? idCandidate
    : `VULN-${fiscalYearNum}-${String(fallbackIndex).padStart(4, '0')}`;

  const vector = sanitizePlainText(
    raw.vector || 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
    120
  );
  const remediationPlan = sanitizePlainText(
    raw.remediationPlan || 'Terapkan pembaruan patch keamanan resmi vendor dan verifikasi regresi.',
    400
  );

  return {
    ok: true,
    value: Object.freeze({
      id,
      cve: cveRaw,
      title,
      quarter,
      fiscalYear: fiscalYearNum,
      cvss,
      severity,
      epss,
      kev,
      cwe,
      cweName,
      assetDomain,
      assetName,
      owner,
      status: statusCandidate,
      discoveredDate,
      slaDays,
      remediatedDate,
      vector,
      remediationPlan
    })
  };
}

/**
 * OWASP CSV Formula Injection Defense.
 * Neutralizes cells starting with =, +, -, @, TAB, or CR so spreadsheet software cannot execute formulas.
 */
export function escapeCsvCell(rawValue) {
  if (rawValue === null || rawValue === undefined) return '""';
  let str = String(rawValue).replace(CONTROL_CHARS_RE, '');
  const trimmedLeft = str.trimStart();
  if (DANGEROUS_CSV_PREFIX.test(str) || DANGEROUS_CSV_PREFIX.test(trimmedLeft)) {
    str = `'${str}`;
  }
  const escapedQuotes = str.replace(/"/g, '""');
  return `"${escapedQuotes}"`;
}

/**
 * Bounded RFC-4180 CSV parser for safe client-side vulnerability report import.
 */
export function parseCsvSafe(csvText, maxBytes = MAX_IMPORT_BYTES) {
  if (typeof csvText !== 'string') {
    throw new Error('Konten CSV tidak valid.');
  }
  if (csvText.length > maxBytes) {
    throw new Error('Ukuran berkas CSV melebihi batas maksimum 2 MB.');
  }

  const rows = [];
  let currentRow = [];
  let currentField = '';
  let inQuotes = false;

  for (let i = 0; i < csvText.length; i += 1) {
    const ch = csvText[i];
    const next = csvText[i + 1];

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        currentField += '"';
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        currentField += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      currentRow.push(currentField);
      currentField = '';
      if (currentRow.length > 40) {
        throw new Error('Jumlah kolom CSV melebihi batas skema.');
      }
    } else if (ch === '\r' || ch === '\n') {
      if (ch === '\r' && next === '\n') {
        i += 1;
      }
      currentRow.push(currentField);
      if (currentRow.some((cell) => cell.trim() !== '')) {
        rows.push(currentRow);
      }
      if (rows.length > MAX_IMPORT_RECORDS + 1) {
        throw new Error(`Jumlah baris CSV melebihi batas aman (${MAX_IMPORT_RECORDS} baris).`);
      }
      currentRow = [];
      currentField = '';
    } else {
      currentField += ch;
    }
  }

  if (currentField.length > 0 || currentRow.length > 0) {
    currentRow.push(currentField);
    if (currentRow.some((cell) => cell.trim() !== '')) {
      rows.push(currentRow);
    }
  }

  if (rows.length < 2) {
    throw new Error('Berkas CSV harus memiliki baris header dan minimal 1 baris data.');
  }

  const headers = rows[0].map((h) => sanitizePlainText(h.replace(/^'/, ''), 40));
  const records = [];

  for (let r = 1; r < rows.length; r += 1) {
    const obj = Object.create(null);
    const row = rows[r];
    for (let c = 0; c < headers.length; c += 1) {
      const key = headers[c];
      if (!key || FORBIDDEN_KEYS.has(key)) continue;
      let val = row[c] ?? '';
      if (val.startsWith("'") && DANGEROUS_CSV_PREFIX.test(val.slice(1))) {
        val = val.slice(1);
      }
      obj[key] = val;
    }
    records.push(obj);
  }
  return records;
}

/**
 * Compute SHA-256 hex digest using Web Crypto API for tamper-evident audit verification.
 */
export async function computeSha256Hex(payloadString) {
  if (!globalThis.crypto || !globalThis.crypto.subtle) {
    return 'sha256-unavailable-in-context';
  }
  const encoder = new TextEncoder();
  const data = encoder.encode(payloadString);
  const hashBuffer = await globalThis.crypto.subtle.digest('SHA-256', data);
  const bytes = new Uint8Array(hashBuffer);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Untrusted-boundary localStorage helper with namespace isolation.
 */
const STORAGE_PREFIX = 'vmd_sec_v1_';

export const safeStorage = {
  getTheme() {
    try {
      const val = globalThis.localStorage?.getItem(`${STORAGE_PREFIX}theme`);
      return val === 'dark' || val === 'light' ? val : null;
    } catch {
      return null;
    }
  },
  setTheme(theme) {
    if (theme !== 'dark' && theme !== 'light') return;
    try {
      globalThis.localStorage?.setItem(`${STORAGE_PREFIX}theme`, theme);
    } catch {
      // Ignore storage quota / privacy restriction errors
    }
  },
  loadDataset() {
    try {
      const raw = globalThis.localStorage?.getItem(`${STORAGE_PREFIX}records`);
      if (!raw) return null;
      const parsed = safeJsonParse(raw);
      if (!Array.isArray(parsed) || parsed.length === 0 || parsed.length > MAX_IMPORT_RECORDS) {
        return null;
      }
      const validated = [];
      for (let i = 0; i < parsed.length; i += 1) {
        const res = validateVulnerabilityRecord(parsed[i], i + 1);
        if (!res.ok) return null;
        validated.push(res.value);
      }
      return validated;
    } catch {
      return null;
    }
  },
  saveDataset(records) {
    try {
      const serialized = JSON.stringify(records);
      if (serialized.length > MAX_IMPORT_BYTES) return false;
      globalThis.localStorage?.setItem(`${STORAGE_PREFIX}records`, serialized);
      return true;
    } catch {
      return false;
    }
  },
  purgeAll() {
    try {
      globalThis.localStorage?.removeItem(`${STORAGE_PREFIX}records`);
      globalThis.localStorage?.removeItem(`${STORAGE_PREFIX}theme`);
      return true;
    } catch {
      return false;
    }
  }
};
