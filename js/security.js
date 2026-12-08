/**
 * Application Security Core Module (AppSec Hardening)
 * - Safe DOM/SVG construction (Zero innerHTML, Zero inline styles, Zero inline event attributes)
 * - Prototype-pollution-safe JSON parsing
 * - Bounded RFC-4180 CSV & Excel Multiline TSV parsers
 * - Strict schema validation & sanitization for Quarterly VA Assessment rows
 * - OWASP CSV Formula Injection neutralization (CWE-1236)
 * - Privacy / Screen-Share Redaction helpers for IP/URL, Report Links & Email_PIC
 * - Web Crypto API SHA-256 cryptographic dataset integrity hashing
 */

const SVG_NS = 'http://www.w3.org/2000/svg';

export const MAX_IMPORT_BYTES = 2 * 1024 * 1024; // 2 MB DoS ceiling
export const MAX_IMPORT_RECORDS = 2000;

export const ALLOWED_QUARTERS = Object.freeze(['Q1', 'Q2', 'Q3', 'Q4']);
export const ALLOWED_SEVERITIES = Object.freeze(['Critical', 'High', 'Medium']);
export const ALLOWED_STATUSES = Object.freeze(['open', 'in_progress', 'remediated', 'risk_accepted']);
export const ALLOWED_SERVICES = Object.freeze([
  'Payment Gateway',
  'Core Settlement & Ledger',
  'Merchant Portal & API',
  'Identity & SSO (IAM)',
  'Cloud CDE & Kubernetes'
]);

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const DANGEROUS_CSV_PREFIX = /^[=+\-@\t\r]/;
const CONTROL_CHARS_EXCEPT_NL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;
const ALL_CONTROL_CHARS_RE = /[\u0000-\u001F\u007F]/g;
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

const ALLOWED_TARGET_SCHEMES = new Set([
  'https:',
  'http:',
  'wss:',
  'ws:',
  'ssh:',
  'grpc:',
  'redis:',
  'postgres:',
  's3:'
]);

/**
 * Strip ASCII control characters and bound single-line plain text length.
 */
export function sanitizePlainText(input, maxLen = 200) {
  if (input === null || input === undefined) return '';
  return String(input)
    .replace(ALL_CONTROL_CHARS_RE, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

/**
 * Strip unsafe control characters while preserving line breaks for multiline cells.
 */
export function sanitizeMultilineText(input, maxLen = 2000) {
  if (input === null || input === undefined) return '';
  return String(input)
    .replace(/\r\n?/g, '\n')
    .replace(CONTROL_CHARS_EXCEPT_NL_RE, '')
    .trim()
    .slice(0, maxLen);
}

/**
 * Validate HTTPS document / report link URLs (e.g., SharePoint, OneDrive, Jira, Portal).
 * Blocks javascript:, data:, vbscript:, file:, HTTP downgrade, and embedded credentials.
 */
export function sanitizeHttpsDocUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 350) return null;
  if (/[<>"'`\s]/.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:') return null;
    if (!parsed.hostname || !parsed.hostname.includes('.')) return null;
    parsed.username = '';
    parsed.password = '';
    return parsed.toString();
  } catch {
    return null;
  }
}

/**
 * Linear-time (ReDoS-safe) validator for Email_PIC (supports single or semicolon-separated PIC emails).
 */
export function sanitizePicEmails(rawInput) {
  const cleaned = sanitizePlainText(rawInput, 180);
  if (!cleaned || cleaned === '-') return 'secops-pic@corp.example';

  const parts = cleaned.split(/[,;\s]+/).filter(Boolean).slice(0, 4);
  const validEmails = [];

  for (const token of parts) {
    if (token.length > 100) return null;
    const atIdx = token.indexOf('@');
    if (atIdx <= 0 || atIdx !== token.lastIndexOf('@') || atIdx >= token.length - 3) {
      return null;
    }
    const local = token.slice(0, atIdx);
    const domain = token.slice(atIdx + 1);
    if (!/^[A-Za-z0-9._+-]+$/.test(local)) return null;
    if (!/^[A-Za-z0-9.-]+\.[A-Za-z]{2,12}$/.test(domain) || domain.includes('..')) return null;
    validEmails.push(token.toLowerCase());
  }

  return validEmails.length > 0 ? validEmails.join('; ') : null;
}

/**
 * Strict validator for affected IPv4 / IPv6 addresses with optional /CIDR or :port.
 */
export function isValidIpTarget(token) {
  if (typeof token !== 'string') return false;
  const val = token.trim();
  if (!val || val.length > 64) return false;

  const bracketV6 = val.match(/^\[([0-9a-fA-F:]+)\](?::(\d{1,5}))?$/);
  if (bracketV6) {
    if (bracketV6[2]) {
      const port = Number(bracketV6[2]);
      if (port < 1 || port > 65535) return false;
    }
    return isPlausibleIpv6(bracketV6[1]);
  }

  const v4Match = val.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2})|:(\d{1,5}))?$/);
  if (v4Match) {
    for (let i = 1; i <= 4; i += 1) {
      const octet = Number(v4Match[i]);
      if (octet < 0 || octet > 255) return false;
    }
    if (v4Match[5] !== undefined) {
      const cidr = Number(v4Match[5]);
      if (cidr < 0 || cidr > 32) return false;
    }
    if (v4Match[6] !== undefined) {
      const port = Number(v4Match[6]);
      if (port < 1 || port > 65535) return false;
    }
    return true;
  }

  const v6Cidr = val.match(/^([0-9a-fA-F:]+)(?:\/(\d{1,3}))?$/);
  if (v6Cidr && v6Cidr[1].includes(':')) {
    if (v6Cidr[2] !== undefined) {
      const prefix = Number(v6Cidr[2]);
      if (prefix < 0 || prefix > 128) return false;
    }
    return isPlausibleIpv6(v6Cidr[1]);
  }

  return false;
}

function isPlausibleIpv6(addr) {
  if (addr.includes(':::')) return false;
  const doubleColons = addr.split('::');
  if (doubleColons.length > 2) return false;
  const groups = addr.split(':').filter((g) => g.length > 0);
  if (groups.length === 0 || groups.length > 8) return false;
  return groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
}

/**
 * Validate affected endpoint URLs or bare hostnames from Excel "IP Address / URL" column.
 * Blocks executable schemes (javascript:, data:, vbscript:, file:, blob:) and HTML metacharacters.
 */
export function sanitizeTargetEntry(rawToken) {
  if (typeof rawToken !== 'string') return null;
  const trimmed = rawToken.trim();
  if (!trimmed || trimmed.length > 180) return null;
  if (/[<>"'`\s]/.test(trimmed)) return null;

  if (isValidIpTarget(trimmed)) {
    return trimmed;
  }

  // Block dangerous schemes explicitly before fallback
  if (/^(javascript|data|vbscript|file|blob|about):/i.test(trimmed)) {
    return null;
  }

  // Bare hostname/path without scheme (e.g. pg-cde.corp.example or api.corp.example:8443/v1)
  const candidateUrl = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  try {
    const parsed = new URL(candidateUrl);
    if (!ALLOWED_TARGET_SCHEMES.has(parsed.protocol)) return null;
    if (!parsed.hostname || (!parsed.hostname.includes('.') && !isValidIpTarget(parsed.hostname))) {
      return null;
    }
    parsed.username = '';
    parsed.password = '';
    return parsed.toString();
  } catch {
    return null;
  }
}

/**
 * Parse and validate multi-value "IP Address / URL" cell (comma, semicolon, pipe, or newline separated).
 */
export function parseTargetList(rawTargets, maxItems = 12) {
  if (rawTargets === null || rawTargets === undefined || rawTargets === '') {
    return { ok: true, values: [] };
  }
  const tokens = Array.isArray(rawTargets)
    ? rawTargets
    : String(rawTargets).split(/[,;|\r\n]+/);

  const seen = new Set();
  const values = [];
  for (const tok of tokens) {
    const cleanTok = tok.trim();
    if (!cleanTok) continue;
    const validated = sanitizeTargetEntry(cleanTok);
    if (!validated) {
      return { ok: false, invalidToken: sanitizePlainText(cleanTok, 60) };
    }
    if (!seen.has(validated)) {
      seen.add(validated);
      values.push(validated);
      if (values.length >= maxItems) break;
    }
  }
  return { ok: true, values };
}

/**
 * Parse multiline Excel "Vulnerability" detail cell into normalized finding items.
 * Example line: "-ADNS Blind SSRF (1)" -> { title: "ADNS Blind SSRF", instances: 1, raw: "ADNS Blind SSRF (1)" }
 */
export function parseFindingsList(rawFindings) {
  if (!rawFindings) return [];
  const lines = Array.isArray(rawFindings)
    ? rawFindings.map((item) => (typeof item === 'object' && item !== null ? item.raw || item.title : String(item)))
    : sanitizeMultilineText(rawFindings, 3000).split('\n');

  const items = [];
  for (const line of lines) {
    const stripped = sanitizePlainText(line.replace(/^[\s•\-*]+/, ''), 200);
    if (!stripped) continue;
    const countMatch = stripped.match(/^(.*?)\s*\((\d{1,4})\)\s*$/);
    if (countMatch && countMatch[1].trim().length >= 2) {
      const title = countMatch[1].trim();
      const instances = Math.max(1, Number.parseInt(countMatch[2], 10));
      items.push(Object.freeze({ title, instances, display: `${title} (${instances})` }));
    } else {
      items.push(Object.freeze({ title: stripped, instances: 1, display: stripped }));
    }
    if (items.length >= 40) break;
  }
  return items;
}

/**
 * Privacy / Screen-Share Redaction helpers for sensitive target URLs, IPs, and PIC emails.
 */
export function maskTargetDisplay(targetStr) {
  const str = String(targetStr || '');
  const v4 = str.match(/^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}(.*)$/);
  if (v4) {
    return `${v4[1]}.${v4[2]}.xxx.xxx${v4[3] || ''}`;
  }
  if (isValidIpTarget(str) && str.includes(':')) {
    const head = str.replace(/^\[/, '').split(':').slice(0, 2).join(':');
    return `${head}:****::****`;
  }
  try {
    const parsed = new URL(str);
    const parts = parsed.hostname.split('.');
    const maskedHost = parts.length >= 2
      ? `${parts[0].slice(0, 2)}***.${parts.slice(-2).join('.')}`
      : '***';
    const port = parsed.port ? `:${parsed.port}` : '';
    const pathSegs = parsed.pathname.split('/').filter(Boolean);
    const tail = pathSegs.length > 0 ? `/***/${pathSegs[pathSegs.length - 1]}` : '/';
    return `${parsed.protocol}//${maskedHost}${port}${tail}`;
  } catch {
    return '***-redacted-target';
  }
}

export function maskEmailDisplay(emailListStr) {
  return String(emailListStr || '')
    .split(';')
    .map((part) => {
      const e = part.trim();
      const at = e.indexOf('@');
      if (at <= 0) return '***@***';
      const user = e.slice(0, at);
      const domParts = e.slice(at + 1).split('.');
      const tld = domParts[domParts.length - 1] || 'id';
      return `${user.slice(0, 2)}***@***.${tld}`;
    })
    .join('; ');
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
      const safeExt = sanitizeHttpsDocUrl(strVal);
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
 * Highest severity present on an asset assessment row, driving SLA window.
 */
export function deriveHighestSeverity(critical, high, medium) {
  if (critical > 0) return 'Critical';
  if (high > 0) return 'High';
  if (medium > 0) return 'Medium';
  return 'Medium';
}

export function defaultSlaDaysForSeverity(severity) {
  switch (severity) {
    case 'Critical': return 7;
    case 'High': return 15;
    default: return 30;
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

function normalizeStatusInput(rawStatus) {
  const s = sanitizePlainText(rawStatus, 32).toLowerCase();
  if (!s || s === 'open' || s === 'belum') return 'open';
  if (s === 'in_progress' || s === 'in progress' || s === 'on progress' || s === 'on-progress' || s === 'wip') {
    return 'in_progress';
  }
  if (s === 'remediated' || s === 'closed' || s === 'done' || s === 'selesai' || s === 'resolved') {
    return 'remediated';
  }
  if (s === 'risk_accepted' || s === 'risk accepted' || s === 'accepted' || s === 'exception') {
    return 'risk_accepted';
  }
  return null;
}

function parseMarkdownOrRawReportLink(rawLinkLabel, rawLinkUrl) {
  const str = sanitizePlainText(rawLinkLabel, 420);
  const mdMatch = str.match(/^\[([^\]]+)\]\(([^)]+)\)$/);
  if (mdMatch) {
    const label = sanitizePlainText(mdMatch[1], 140);
    const safeUrl = sanitizeHttpsDocUrl(mdMatch[2]);
    return { reportName: label || 'VA_Report.pdf', reportUrl: safeUrl };
  }
  const directUrl = sanitizeHttpsDocUrl(str);
  if (directUrl && !rawLinkUrl) {
    const pathTail = directUrl.split('/').filter(Boolean).pop() || 'VA_Report.pdf';
    return { reportName: sanitizePlainText(decodeURIComponent(pathTail), 140), reportUrl: directUrl };
  }
  return {
    reportName: sanitizePlainText(str || 'Report_VA_Unlinked.pdf', 140),
    reportUrl: rawLinkUrl ? sanitizeHttpsDocUrl(String(rawLinkUrl)) : null
  };
}

/**
 * Validate and normalize a Quarterly Asset Vulnerability Assessment row matching the Excel format:
 * No | Status | Services / Product | Asset Name | IP Address / URL | Critical | High | Medium |
 * Link Report | Vulnerability (Findings List) | Action Plan | Doc Tambahan | Email_PIC
 */
export function validateVulnerabilityRecord(raw, fallbackIndex = 1) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, error: `Baris #${fallbackIndex}: format data tidak valid.` };
  }

  const quarter = sanitizePlainText(raw.quarter || 'Q4', 4).toUpperCase();
  if (!ALLOWED_QUARTERS.includes(quarter)) {
    return { ok: false, error: `Baris #${fallbackIndex}: kuartal harus Q1, Q2, Q3, atau Q4.` };
  }

  const fiscalYear = Number.parseInt(String(raw.fiscalYear ?? 2026), 10);
  if (!Number.isInteger(fiscalYear) || fiscalYear < 2024 || fiscalYear > 2030) {
    return { ok: false, error: `Baris #${fallbackIndex}: tahun fiskal harus antara 2024–2030.` };
  }

  const status = normalizeStatusInput(raw.status);
  if (!status) {
    return {
      ok: false,
      error: `Baris #${fallbackIndex}: status "${sanitizePlainText(raw.status, 30)}" tidak valid (gunakan Open, On Progress, Closed, atau Risk Accepted).`
    };
  }

  const serviceProduct = sanitizePlainText(raw.serviceProduct || raw.assetDomain, 80);
  if (serviceProduct.length < 2) {
    return { ok: false, error: `Baris #${fallbackIndex}: kolom Services / Product wajib diisi.` };
  }

  const assetName = sanitizePlainText(raw.assetName, 120);
  if (assetName.length < 2) {
    return { ok: false, error: `Baris #${fallbackIndex}: kolom Asset Name wajib diisi.` };
  }

  const targetResult = parseTargetList(raw.targets ?? raw.ipOrUrl ?? raw.affectedUrls, 12);
  if (!targetResult.ok) {
    return {
      ok: false,
      error: `Baris #${fallbackIndex} (${assetName}): IP Address / URL "${targetResult.invalidToken}" tidak valid atau menggunakan skema berbahaya.`
    };
  }
  if (targetResult.values.length === 0) {
    return {
      ok: false,
      error: `Baris #${fallbackIndex} (${assetName}): minimal satu IP Address atau URL terdampak wajib diisi.`
    };
  }

  const parseCount = (val, label) => {
    if (val === undefined || val === null || String(val).trim() === '' || String(val).trim() === '-') {
      return 0;
    }
    const n = Number.parseInt(String(val).trim(), 10);
    if (!Number.isInteger(n) || n < 0 || n > 5000) {
      return { error: `Baris #${fallbackIndex} (${assetName}): jumlah ${label} harus bilangan bulat 0–5000.` };
    }
    return n;
  };

  const critical = parseCount(raw.critical, 'Critical');
  if (typeof critical === 'object') return { ok: false, error: critical.error };
  const high = parseCount(raw.high, 'High');
  if (typeof high === 'object') return { ok: false, error: high.error };
  const medium = parseCount(raw.medium, 'Medium');
  if (typeof medium === 'object') return { ok: false, error: medium.error };

  const findings = parseFindingsList(raw.findings ?? raw.vulnerabilityList ?? raw.title);
  if (findings.length === 0 && (critical + high + medium) > 0) {
    return {
      ok: false,
      error: `Baris #${fallbackIndex} (${assetName}): rincian daftar Vulnerability wajib diisi ketika terdapat temuan.`
    };
  }

  const { reportName, reportUrl } = parseMarkdownOrRawReportLink(
    raw.reportName ?? raw.linkReport,
    raw.reportUrl
  );

  const actionPlan = sanitizeMultilineText(
    raw.actionPlan || raw.remediationPlan || 'Terapkan remediasi sesuai rekomendasi laporan VA dan verifikasi re-test.',
    800
  );

  const additionalDocRaw = sanitizePlainText(raw.additionalDoc ?? raw.docTambahan ?? '-', 240);
  const additionalDocUrl = raw.additionalDocUrl ? sanitizeHttpsDocUrl(String(raw.additionalDocUrl)) : sanitizeHttpsDocUrl(additionalDocRaw);
  const additionalDoc = additionalDocRaw || '-';

  const emailPic = sanitizePicEmails(raw.emailPic ?? raw.owner);
  if (!emailPic) {
    return {
      ok: false,
      error: `Baris #${fallbackIndex} (${assetName}): format Email_PIC tidak valid (contoh: pic-team@corp.example).`
    };
  }

  const defaultDiscoveredByQ = {
    Q1: `${fiscalYear}-02-15`,
    Q2: `${fiscalYear}-05-15`,
    Q3: `${fiscalYear}-08-15`,
    Q4: `${fiscalYear}-11-26`
  };

  // Try extracting YYYY-MM-DD from reportName if discoveredDate omitted
  const reportDateMatch = reportName.match(/(202\d-\d{2}-\d{2})/);
  const discoveredCandidate = sanitizePlainText(
    raw.discoveredDate || (reportDateMatch ? reportDateMatch[1] : defaultDiscoveredByQ[quarter]),
    10
  );
  if (!isValidCalendarDate(discoveredCandidate)) {
    return {
      ok: false,
      error: `Baris #${fallbackIndex} (${assetName}): tanggal laporan "${discoveredCandidate}" tidak valid (YYYY-MM-DD).`
    };
  }

  const highestSeverity = deriveHighestSeverity(critical, high, medium);
  const slaDaysInput = raw.slaDays !== undefined && raw.slaDays !== ''
    ? Number.parseInt(String(raw.slaDays), 10)
    : defaultSlaDaysForSeverity(highestSeverity);
  const slaDays = Number.isInteger(slaDaysInput) && slaDaysInput >= 1 && slaDaysInput <= 365
    ? slaDaysInput
    : defaultSlaDaysForSeverity(highestSeverity);

  let remediatedDate = null;
  if (raw.remediatedDate && String(raw.remediatedDate).trim() !== '') {
    const remCandidate = sanitizePlainText(raw.remediatedDate, 10);
    if (!isValidCalendarDate(remCandidate)) {
      return { ok: false, error: `Baris #${fallbackIndex} (${assetName}): tanggal selesai "${remCandidate}" tidak valid.` };
    }
    if (remCandidate < discoveredCandidate) {
      return { ok: false, error: `Baris #${fallbackIndex} (${assetName}): tanggal selesai mendahului tanggal laporan.` };
    }
    remediatedDate = remCandidate;
  } else if (status === 'remediated') {
    remediatedDate = discoveredCandidate;
  }

  const idCandidate = sanitizePlainText(raw.id, 32);
  const id = /^VA-\d{4}-\d{3,5}$/.test(idCandidate)
    ? idCandidate
    : `VA-${fiscalYear}-${String(fallbackIndex).padStart(3, '0')}`;

  return {
    ok: true,
    value: Object.freeze({
      id,
      no: fallbackIndex,
      quarter,
      fiscalYear,
      status,
      serviceProduct,
      assetName,
      targets: Object.freeze(targetResult.values),
      critical,
      high,
      medium,
      totalFindings: critical + high + medium,
      highestSeverity,
      reportName,
      reportUrl,
      findings: Object.freeze(findings),
      actionPlan,
      additionalDoc,
      additionalDocUrl,
      emailPic,
      discoveredDate: discoveredCandidate,
      slaDays,
      remediatedDate
    })
  };
}

/**
 * OWASP CSV Formula Injection Defense (CWE-1236).
 * Neutralizes cells starting with =, +, -, @, TAB, or CR (such as "-ADNS Blind SSRF (1)")
 * so Microsoft Excel / LibreOffice Calc will not execute formulas or show #NAME? errors.
 */
export function escapeCsvCell(rawValue) {
  if (rawValue === null || rawValue === undefined) return '""';
  let str = String(rawValue).replace(CONTROL_CHARS_EXCEPT_NL_RE, '');
  const trimmedLeft = str.trimStart();
  if (DANGEROUS_CSV_PREFIX.test(str) || DANGEROUS_CSV_PREFIX.test(trimmedLeft)) {
    str = `'${str}`;
  }
  const escapedQuotes = str.replace(/"/g, '""');
  return `"${escapedQuotes}"`;
}

/**
 * Generic bounded delimited parser supporting RFC-4180 quoted multiline cells
 * for BOTH comma-separated (.csv) and Excel clipboard tab-separated (TSV) data.
 */
function parseDelimitedGrid(rawText, delimiter = ',', maxBytes = MAX_IMPORT_BYTES) {
  if (typeof rawText !== 'string') {
    throw new Error('Konten tabel tidak valid.');
  }
  if (rawText.length > maxBytes) {
    throw new Error('Ukuran data melebihi batas maksimum 2 MB.');
  }

  const rows = [];
  let currentRow = [];
  let currentField = '';
  let inQuotes = false;

  for (let i = 0; i < rawText.length; i += 1) {
    const ch = rawText[i];
    const next = rawText[i + 1];

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        currentField += '"';
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        currentField += ch;
      }
    } else if (ch === '"' && currentField.length === 0) {
      inQuotes = true;
    } else if (ch === delimiter) {
      currentRow.push(currentField);
      currentField = '';
      if (currentRow.length > 30) {
        throw new Error('Jumlah kolom melebihi batas aman skema.');
      }
    } else if (ch === '\r' || ch === '\n') {
      if (ch === '\r' && next === '\n') {
        i += 1;
      }
      currentRow.push(currentField);
      if (currentRow.some((cell) => cell.trim() !== '')) {
        rows.push(currentRow);
      }
      if (rows.length > MAX_IMPORT_RECORDS + 3) {
        throw new Error(`Jumlah baris melebihi batas aman (${MAX_IMPORT_RECORDS} baris).`);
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

  return rows.map((row) =>
    row.map((cell) => {
      let v = cell.trim();
      if (v.startsWith("'") && DANGEROUS_CSV_PREFIX.test(v.slice(1))) {
        v = v.slice(1);
      }
      return v;
    })
  );
}

const HEADER_ALIAS_MAP = Object.freeze({
  no: 'no',
  quarter: 'quarter',
  kuartal: 'quarter',
  fiscalyear: 'fiscalYear',
  status: 'status',
  servicesproduct: 'serviceProduct',
  serviceproduct: 'serviceProduct',
  services: 'serviceProduct',
  product: 'serviceProduct',
  assetname: 'assetName',
  asset: 'assetName',
  ipaddressurl: 'targets',
  ipurl: 'targets',
  targets: 'targets',
  url: 'targets',
  ipaddress: 'targets',
  critical: 'critical',
  high: 'high',
  medium: 'medium',
  linkreport: 'reportName',
  reportname: 'reportName',
  reporturl: 'reportUrl',
  vulnerability: 'findings',
  detailvulnerability: 'findings',
  findings: 'findings',
  actionplan: 'actionPlan',
  doctambahan: 'additionalDoc',
  additionaldoc: 'additionalDoc',
  emailpic: 'emailPic',
  pic: 'emailPic',
  discovereddate: 'discoveredDate',
  tanggalreport: 'discoveredDate',
  sladays: 'slaDays',
  remediateddate: 'remediatedDate'
});

function normalizeHeaderKey(rawHeader) {
  const slug = String(rawHeader || '')
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '');
  return HEADER_ALIAS_MAP[slug] || null;
}

/**
 * Parse CSV file supporting both flat exported headers and 2-row merged Excel headers.
 */
export function parseCsvSafe(csvText, defaultQuarter = 'Q4') {
  const rows = parseDelimitedGrid(csvText, ',');
  return mapGridRowsToRawObjects(rows, defaultQuarter);
}

/**
 * Parse direct Copy-Paste TSV from Microsoft Excel / Google Sheets (supports 2-row merged headers
 * and Alt+Enter multiline Vulnerability cells).
 */
export function parseExcelTsvSafe(tsvText, defaultQuarter = 'Q4') {
  const delimiter = tsvText.includes('\t') ? '\t' : ',';
  const rows = parseDelimitedGrid(tsvText, delimiter);
  return mapGridRowsToRawObjects(rows, defaultQuarter);
}

function mapGridRowsToRawObjects(rows, defaultQuarter = 'Q4') {
  if (rows.length === 0) {
    throw new Error('Data kosong. Tempel atau pilih minimal 1 baris data.');
  }

  const firstNormalized = rows[0].map(normalizeHeaderKey);
  const hasHeaderRow = firstNormalized.includes('assetName') || firstNormalized.includes('serviceProduct');

  // Positional Excel order fallback when user copies data rows without header row:
  // 0:No | 1:Status | 2:Services/Product | 3:Asset Name | 4:IP Address/URL |
  // 5:Critical | 6:High | 7:Medium | 8:Link Report | 9:Vulnerability | 10:Action Plan | 11:Doc Tambahan | 12:Email_PIC
  const EXCEL_POSITIONAL_KEYS = [
    'no',
    'status',
    'serviceProduct',
    'assetName',
    'targets',
    'critical',
    'high',
    'medium',
    'reportName',
    'findings',
    'actionPlan',
    'additionalDoc',
    'emailPic'
  ];

  let columnKeys = EXCEL_POSITIONAL_KEYS;
  let dataStartRow = 0;

  if (hasHeaderRow) {
    dataStartRow = 1;
    const row1 = rows[0];
    const row2 = rows[1] || [];
    const row2Norm = row2.map(normalizeHeaderKey);
    const isTwoRowExcelHeader = row2Norm.includes('critical') && row2Norm.includes('high');

    if (isTwoRowExcelHeader) {
      dataStartRow = 2;
      let seenVulnGroup = false;
      columnKeys = row1.map((h1, idx) => {
        const k2 = row2Norm[idx];
        if (k2 === 'critical' || k2 === 'high' || k2 === 'medium') {
          seenVulnGroup = true;
          return k2;
        }
        const k1 = normalizeHeaderKey(h1);
        if (k1 === 'findings' && !seenVulnGroup) {
          seenVulnGroup = true;
          return 'critical';
        }
        return k1;
      });
    } else {
      // Single header row — disambiguate duplicate "Vulnerability" headers if present
      let vulnHeaderSeen = 0;
      columnKeys = row1.map((h1) => {
        const k = normalizeHeaderKey(h1);
        if (k === 'findings') {
          vulnHeaderSeen += 1;
          if (vulnHeaderSeen === 1 && firstNormalized.filter((x) => x === 'findings').length > 1) {
            return 'critical';
          }
        }
        return k;
      });
    }
  }

  const records = [];
  for (let r = dataStartRow; r < rows.length; r += 1) {
    const row = rows[r];
    if (row.every((c) => !c)) continue;

    const obj = Object.create(null);
    obj.quarter = defaultQuarter;

    for (let c = 0; c < row.length; c += 1) {
      const key = columnKeys[c];
      if (!key || FORBIDDEN_KEYS.has(key)) continue;
      if (row[c] !== '') {
        obj[key] = row[c];
      }
    }
    records.push(obj);
  }

  if (records.length === 0) {
    throw new Error('Tidak ditemukan baris data aset/kerentanan setelah baris header.');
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
 * Untrusted-boundary localStorage helper with namespace isolation (v3 Excel VA schema).
 */
const STORAGE_PREFIX = 'vmd_va_v3_';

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
      for (const prefix of ['vmd_va_v3_', 'vmd_sec_v2_', 'vmd_sec_v1_']) {
        globalThis.localStorage?.removeItem(`${prefix}records`);
        globalThis.localStorage?.removeItem(`${prefix}theme`);
      }
      return true;
    } catch {
      return false;
    }
  }
};
