/**
 * Vulnerability Management Dashboard — Main Application Controller
 * Strict CSP ('self') | Safe DOM Rendering | Web Crypto Integrity Verification
 */

import {
  ALLOWED_QUARTERS,
  MAX_IMPORT_BYTES,
  MAX_IMPORT_RECORDS,
  buildAdvisoryUrl,
  clearNode,
  computeSha256Hex,
  defaultSlaDaysForSeverity,
  deriveSeverityFromCvss,
  el,
  escapeCsvCell,
  parseCsvSafe,
  safeJsonParse,
  safeStorage,
  sanitizePlainText,
  validateVulnerabilityRecord
} from './security.js';

import {
  REFERENCE_DATE_ISO,
  computeDashboardAnalytics,
  evaluateSla,
  getBaselineDataset
} from './data.js';

import {
  createMeterSvg,
  renderDomainAndCwePanel,
  renderQuarterlyTrendChart,
  renderRiskQuadrantChart,
  renderSeveritySlaPanel
} from './charts.js';

const QUARTER_LABELS = Object.freeze({
  Q1: 'Kuartal I (Q1) FY 2026 · Jan – Mar',
  Q2: 'Kuartal II (Q2) FY 2026 · Apr – Jun',
  Q3: 'Kuartal III (Q3) FY 2026 · Jul – Sep',
  Q4: 'Kuartal IV (Q4) FY 2026 · Okt – Des (Aktif)',
  ALL: 'Rekapitulasi Tahunan Penuh (Q1 – Q4) FY 2026'
});

const STATUS_LABELS = Object.freeze({
  open: 'Open',
  in_progress: 'In Progress',
  remediated: 'Remediated',
  risk_accepted: 'Risk Accepted'
});

const PAGE_SIZE = 10;

const state = {
  records: [],
  isCustomDataset: false,
  datasetSha256: '',
  selectedQuarter: 'Q4',
  selectedDomain: 'ALL',
  searchQuery: '',
  severityFilter: 'ALL',
  statusFilter: 'ALL',
  triageFilter: 'ALL',
  sortField: 'cvss',
  sortDir: 'desc',
  currentPage: 1,
  activeDrawerId: null,
  theme: 'light'
};

function initTheme() {
  const stored = safeStorage.getTheme();
  const prefersDark = globalThis.matchMedia?.('(prefers-color-scheme: dark)').matches;
  state.theme = stored || (prefersDark ? 'dark' : 'light');
  applyTheme();
}

function applyTheme() {
  document.documentElement.setAttribute('data-theme', state.theme);
  const label = document.getElementById('theme-icon-label');
  if (label) {
    label.textContent = state.theme === 'dark' ? 'LIGHT' : 'DARK';
  }
}

function initDataset() {
  const persisted = safeStorage.loadDataset();
  if (persisted && persisted.length > 0) {
    state.records = persisted;
    state.isCustomDataset = true;
  } else {
    state.records = getBaselineDataset();
    state.isCustomDataset = false;
  }
}

async function refreshIntegrityHash() {
  const canonical = JSON.stringify(state.records);
  const digest = await computeSha256Hex(canonical);
  state.datasetSha256 = digest;

  const chip = document.getElementById('dataset-hash-chip');
  if (chip) {
    chip.textContent = `SHA-256: ${digest.slice(0, 16)}…`;
  }
  const fullBox = document.getElementById('security-full-sha256');
  if (fullBox) {
    fullBox.textContent = digest;
  }
  const sourceInd = document.getElementById('dataset-source-indicator');
  if (sourceInd) {
    sourceInd.textContent = state.isCustomDataset
      ? `Dataset: Workspace Lokal (${state.records.length} temuan)`
      : `Dataset: Baseline FY 2026 (${state.records.length} temuan)`;
  }
}

function showNotification(message, variant = 'info') {
  const banner = document.getElementById('notification-banner');
  const textNode = document.getElementById('notification-text');
  if (!banner || !textNode) return;

  banner.className = 'notification-bar';
  if (variant === 'error') banner.classList.add('is-error');
  if (variant === 'success') banner.classList.add('is-success');

  textNode.textContent = sanitizePlainText(message, 280);
  banner.hidden = false;
}

function hideNotification() {
  const banner = document.getElementById('notification-banner');
  if (banner) banner.hidden = true;
}

function buildDeltaBadge(currentVal, prevVal, prevQuarter, lowerIsBetter = false, suffix = '') {
  if (prevVal === null || prevVal === undefined || !prevQuarter) {
    return el('span', { className: 'delta-pill delta-neutral' }, 'Rekap FY26');
  }
  const rawDiff = Math.round((currentVal - prevVal) * 10) / 10;
  if (rawDiff === 0) {
    return el('span', { className: 'delta-pill delta-neutral' }, `0${suffix} vs ${prevQuarter}`);
  }
  const sign = rawDiff > 0 ? '+' : '';
  const improved = lowerIsBetter ? rawDiff < 0 : rawDiff > 0;
  const cls = improved ? 'delta-good' : 'delta-warn';
  return el('span', { className: `delta-pill ${cls}` }, `${sign}${rawDiff}${suffix} vs ${prevQuarter}`);
}

function renderKpiStrip(analytics) {
  const container = document.getElementById('kpi-strip');
  if (!container) return;
  clearNode(container);

  const cur = analytics.current;
  const prev = analytics.previous;
  const prevQ = analytics.previousQuarter;

  // 1. Active Findings
  const cardActive = el('article', { className: 'kpi-card', id: 'kpi-card-active' }, [
    el('div', { className: 'kpi-header' }, [
      el('span', { className: 'kpi-label' }, 'Temuan Aktif (Open & In-Progress)'),
      buildDeltaBadge(cur.activeTotal, prev?.activeTotal, prevQ, true, '')
    ]),
    el('div', { className: 'kpi-value-row' }, [
      el('div', {}, [
        el('span', { className: 'kpi-value' }, String(cur.activeTotal)),
        el('span', { className: 'kpi-unit' }, `/ ${cur.total} total`)
      ])
    ]),
    el('div', { className: 'kpi-footer' }, [
      createMeterSvg(
        [
          { value: cur.activeBySeverity.Critical, fillClass: 'svg-fill-critical' },
          { value: cur.activeBySeverity.High, fillClass: 'svg-fill-high' },
          { value: cur.activeBySeverity.Medium, fillClass: 'svg-fill-medium' },
          { value: cur.activeBySeverity.Low, fillClass: 'svg-fill-low' }
        ],
        Math.max(1, cur.activeTotal),
        'Proporsi keparahan temuan aktif'
      ),
      el('div', { className: 'kpi-caption' }, [
        el('span', {}, `${cur.openCount} Open · ${cur.inProgressCount} In Progress`),
        el('span', { className: 'mono' }, `${cur.activeBySeverity.Critical}C/${cur.activeBySeverity.High}H`)
      ])
    ])
  ]);

  // 2. Remediation Rate
  const cardRemediation = el('article', { className: 'kpi-card', id: 'kpi-card-remediation' }, [
    el('div', { className: 'kpi-header' }, [
      el('span', { className: 'kpi-label' }, 'Tingkat Remediasi Kuartalan'),
      buildDeltaBadge(cur.remediationRate, prev?.remediationRate, prevQ, false, '%')
    ]),
    el('div', { className: 'kpi-value-row' }, [
      el('div', {}, [
        el('span', { className: 'kpi-value' }, cur.remediationRate.toFixed(1)),
        el('span', { className: 'kpi-unit' }, '%')
      ])
    ]),
    el('div', { className: 'kpi-footer' }, [
      createMeterSvg(
        [{ value: cur.remediationRate, fillClass: 'svg-fill-remediated' }],
        100,
        `Tingkat remediasi ${cur.remediationRate}%`
      ),
      el('div', { className: 'kpi-caption' }, [
        el('span', {}, `${cur.remediatedCount} selesai diremediasi`),
        el('span', {}, `${cur.acceptedCount} risiko diterima`)
      ])
    ])
  ]);

  // 3. Critical & CISA KEV Exposure
  const cardKev = el('article', { className: 'kpi-card', id: 'kpi-card-kev' }, [
    el('div', { className: 'kpi-header' }, [
      el('span', { className: 'kpi-label' }, 'Eksposur Kritis & CISA KEV'),
      cur.kevActiveCount > 0
        ? el('span', { className: 'delta-pill delta-warn' }, `${cur.kevActiveCount} KEV Aktif`)
        : el('span', { className: 'delta-pill delta-good' }, '0 KEV Aktif')
    ]),
    el('div', { className: 'kpi-value-row' }, [
      el('div', {}, [
        el('span', { className: 'kpi-value' }, String(cur.criticalActiveCount)),
        el('span', { className: 'kpi-unit' }, 'Critical Aktif')
      ])
    ]),
    el('div', { className: 'kpi-footer' }, [
      createMeterSvg(
        [
          { value: cur.criticalActiveCount, fillClass: 'svg-fill-critical' },
          { value: Math.max(0, cur.highEpssActiveCount - cur.criticalActiveCount), fillClass: 'svg-fill-high' }
        ],
        Math.max(1, cur.total),
        'Proporsi temuan kritis dan EPSS tinggi'
      ),
      el('div', { className: 'kpi-caption' }, [
        el('span', {}, `EPSS >= 50% aktif: ${cur.highEpssActiveCount}`),
        el('span', {}, 'Target SLA <= 7 hari')
      ])
    ])
  ]);

  // 4. MTTR (Mean Time to Remediate)
  const cardMttr = el('article', { className: 'kpi-card', id: 'kpi-card-mttr' }, [
    el('div', { className: 'kpi-header' }, [
      el('span', { className: 'kpi-label' }, 'Rata-rata MTTR Remediasi'),
      buildDeltaBadge(cur.mttrDays, prev?.mttrDays, prevQ, true, 'h')
    ]),
    el('div', { className: 'kpi-value-row' }, [
      el('div', {}, [
        el('span', { className: 'kpi-value' }, cur.mttrDays.toFixed(1)),
        el('span', { className: 'kpi-unit' }, 'hari')
      ])
    ]),
    el('div', { className: 'kpi-footer' }, [
      createMeterSvg(
        [
          {
            value: Math.min(30, cur.mttrDays),
            fillClass: cur.mttrDays <= 14 ? 'svg-fill-good' : 'svg-fill-high'
          }
        ],
        30,
        `Rata-rata waktu remediasi ${cur.mttrDays} hari`
      ),
      el('div', { className: 'kpi-caption' }, [
        el('span', {}, 'Target korporat <= 14.0 hari'),
        el('span', {}, cur.mttrDays <= 14 ? 'Memenuhi target' : 'Perlu akselerasi')
      ])
    ])
  ]);

  // 5. SLA Compliance
  const cardSla = el('article', { className: 'kpi-card', id: 'kpi-card-sla' }, [
    el('div', { className: 'kpi-header' }, [
      el('span', { className: 'kpi-label' }, 'Tingkat Kepatuhan SLA'),
      buildDeltaBadge(cur.slaComplianceRate, prev?.slaComplianceRate, prevQ, false, '%')
    ]),
    el('div', { className: 'kpi-value-row' }, [
      el('div', {}, [
        el('span', { className: 'kpi-value' }, cur.slaComplianceRate.toFixed(1)),
        el('span', { className: 'kpi-unit' }, '%')
      ])
    ]),
    el('div', { className: 'kpi-footer' }, [
      createMeterSvg(
        [
          {
            value: cur.slaComplianceRate,
            fillClass: cur.slaComplianceRate >= 85 ? 'svg-fill-good' : 'svg-fill-medium'
          }
        ],
        100,
        `Kepatuhan SLA ${cur.slaComplianceRate}%`
      ),
      el('div', { className: 'kpi-caption' }, [
        cur.overdueActiveCount > 0
          ? el('span', { className: 'sla-overdue' }, `${cur.overdueActiveCount} aktif melewati SLA`)
          : el('span', { className: 'sla-ontrack' }, 'Seluruh temuan aktif sesuai SLA'),
        el('span', {}, `Ref: ${REFERENCE_DATE_ISO}`)
      ])
    ])
  ]);

  container.append(cardActive, cardRemediation, cardKev, cardMttr, cardSla);
}

function renderSummaryStrips(analytics) {
  const trendSummary = document.getElementById('quarterly-trend-summary');
  if (trendSummary) {
    clearNode(trendSummary);
    const totalFyDiscovered = analytics.quarterlySeries.reduce((acc, q) => acc + q.discovered, 0);
    const totalFyRemediated = analytics.quarterlySeries.reduce((acc, q) => acc + q.remediated, 0);
    const q1Mttr = analytics.quarterlySeries[0]?.mttrDays ?? 0;
    const q4Mttr = analytics.quarterlySeries[3]?.mttrDays ?? 0;

    trendSummary.append(
      el('span', {}, `Total FY26: ${totalFyDiscovered} ditemukan · ${totalFyRemediated} diremediasi`),
      el('span', { className: 'mono' }, `Tren MTTR Q1 (${q1Mttr}h) -> Q4 (${q4Mttr}h)`)
    );
  }

  const quadSummary = document.getElementById('quadrant-summary');
  if (quadSummary) {
    clearNode(quadSummary);
    const p1Active = analytics.scopedRecords.filter(
      (r) => (r.status === 'open' || r.status === 'in_progress') && r.cvss >= 7.0 && r.epss >= 0.5
    ).length;
    quadSummary.append(
      el('span', {}, `Kuadran P1 Aktif (CVSS >= 7.0 & EPSS >= 50%): ${p1Active} temuan`),
      el('span', {}, 'Klik titik kerentanan untuk inspeksi teknis')
    );
  }
}

function getFilteredAndSortedRecords(scopedRecords) {
  const query = state.searchQuery.trim().toLowerCase();

  const filtered = scopedRecords.filter((rec) => {
    if (state.severityFilter !== 'ALL' && rec.severity !== state.severityFilter) {
      return false;
    }

    if (state.statusFilter === 'ACTIVE') {
      if (rec.status !== 'open' && rec.status !== 'in_progress') return false;
    } else if (state.statusFilter !== 'ALL' && rec.status !== state.statusFilter) {
      return false;
    }

    if (state.triageFilter === 'KEV' && !rec.kev) return false;
    if (state.triageFilter === 'OVERDUE') {
      const sla = evaluateSla(rec);
      if (rec.status === 'remediated' || rec.status === 'risk_accepted' || !sla.isOverdue) {
        return false;
      }
    }
    if (state.triageFilter === 'P1') {
      if (rec.cvss < 7.0 || rec.epss < 0.5) return false;
    }

    if (query) {
      const haystack = `${rec.cve} ${rec.title} ${rec.assetName} ${rec.assetDomain} ${rec.cwe} ${rec.cweName} ${rec.owner}`.toLowerCase();
      if (!haystack.includes(query)) return false;
    }

    return true;
  });

  const dir = state.sortDir === 'asc' ? 1 : -1;
  filtered.sort((a, b) => {
    if (state.sortField === 'cvss') {
      return (a.cvss - b.cvss) * dir || (a.epss - b.epss) * dir;
    }
    if (state.sortField === 'epss') {
      return (a.epss - b.epss) * dir || (a.cvss - b.cvss) * dir;
    }
    if (state.sortField === 'sla') {
      const slaA = evaluateSla(a).remainingDays;
      const slaB = evaluateSla(b).remainingDays;
      return (slaA - slaB) * dir;
    }
    return a.cve.localeCompare(b.cve) * dir;
  });

  return filtered;
}

function renderVulnerabilityTable(scopedRecords) {
  const tbody = document.getElementById('vuln-table-body');
  const countSubtitle = document.getElementById('register-count-subtitle');
  const pageSummary = document.getElementById('pagination-summary');
  const pageIndicator = document.getElementById('pagination-page-indicator');
  const prevBtn = document.getElementById('btn-prev-page');
  const nextBtn = document.getElementById('btn-next-page');

  if (!tbody) return;
  clearNode(tbody);

  const filtered = getFilteredAndSortedRecords(scopedRecords);
  const totalPages = Math.max(1, Math.ceil(filtered.length / PAGE_SIZE));
  if (state.currentPage > totalPages) {
    state.currentPage = totalPages;
  }

  const startIdx = (state.currentPage - 1) * PAGE_SIZE;
  const pageItems = filtered.slice(startIdx, startIdx + PAGE_SIZE);

  if (countSubtitle) {
    countSubtitle.textContent = `Menampilkan ${filtered.length} dari ${scopedRecords.length} temuan dalam cakupan periode — klik baris untuk rincian teknis & pembaruan status`;
  }

  // Update sort indicators
  for (const key of ['cve', 'cvss', 'epss', 'sla']) {
    const ind = document.getElementById(`sort-ind-${key}`);
    if (ind) {
      ind.textContent = state.sortField === key ? (state.sortDir === 'asc' ? '▲' : '▼') : '';
    }
  }

  if (pageItems.length === 0) {
    const emptyRow = el('tr', {}, [
      el('td', { colspan: '7', className: 'empty-state' }, 'Tidak ada temuan kerentanan yang cocok dengan filter pencarian saat ini.')
    ]);
    tbody.appendChild(emptyRow);
  } else {
    const sevClassMap = {
      Critical: 'sev-critical',
      High: 'sev-high',
      Medium: 'sev-medium',
      Low: 'sev-low'
    };

    for (const rec of pageItems) {
      const sla = evaluateSla(rec);
      const row = el(
        'tr',
        {
          className: 'vuln-row',
          tabindex: '0',
          'aria-label': `Buka rincian ${rec.cve} ${rec.title}`
        },
        [
          // Col 1: CVE & Quarter
          el('td', {}, [
            el('div', { className: 'cve-cell' }, [
              el('div', { className: 'cve-id-line' }, [
                el('span', { className: 'cve-id' }, rec.cve),
                rec.kev ? el('span', { className: 'kev-tag', title: 'CISA Known Exploited Vulnerability' }, 'KEV') : null
              ]),
              el('span', { className: 'vuln-meta-sub mono' }, `${rec.quarter} ${rec.fiscalYear} · ${rec.cwe}`)
            ])
          ]),
          // Col 2: Title & Asset
          el('td', { className: 'vuln-title-cell' }, [
            el('div', { className: 'vuln-title-text', title: rec.title }, rec.title),
            el('div', { className: 'vuln-meta-sub mono' }, rec.assetName)
          ]),
          // Col 3: Severity & CVSS
          el('td', {}, [
            el('span', { className: `sev-badge ${sevClassMap[rec.severity]}` }, `${rec.severity} · ${rec.cvss.toFixed(1)}`)
          ]),
          // Col 4: EPSS
          el('td', { className: 'mono' }, `${(rec.epss * 100).toFixed(1)}%`),
          // Col 5: Domain & Owner
          el('td', {}, [
            el('div', {}, rec.assetDomain),
            el('div', { className: 'vuln-meta-sub' }, rec.owner)
          ]),
          // Col 6: SLA Status
          el('td', {}, [
            el('div', { className: sla.isOverdue ? 'sla-overdue' : 'sla-ontrack' }, sla.label),
            el('div', { className: 'vuln-meta-sub mono' }, `Target: ${sla.dueDate}`)
          ]),
          // Col 7: Status Badge
          el('td', {}, [
            el('span', { className: `status-badge status-${rec.status}` }, STATUS_LABELS[rec.status] || rec.status)
          ])
        ]
      );

      row.addEventListener('click', () => openDetailDrawer(rec.id));
      row.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          openDetailDrawer(rec.id);
        }
      });

      tbody.appendChild(row);
    }
  }

  if (pageSummary) {
    const from = filtered.length === 0 ? 0 : startIdx + 1;
    const to = Math.min(filtered.length, startIdx + PAGE_SIZE);
    pageSummary.textContent = `Baris ${from}–${to} dari ${filtered.length} temuan`;
  }
  if (pageIndicator) {
    pageIndicator.textContent = `Hal ${state.currentPage} / ${totalPages}`;
  }
  if (prevBtn) prevBtn.disabled = state.currentPage <= 1;
  if (nextBtn) nextBtn.disabled = state.currentPage >= totalPages;
}

function updateHeaderState() {
  const subtitle = document.getElementById('active-period-subtitle');
  if (subtitle) {
    const scopeSuffix = state.selectedDomain === 'ALL' ? 'Seluruh Infrastruktur' : state.selectedDomain;
    subtitle.textContent = `${QUARTER_LABELS[state.selectedQuarter] || QUARTER_LABELS.Q4} · Cakupan: ${scopeSuffix}`;
  }

  const tabs = document.querySelectorAll('.quarter-tab');
  tabs.forEach((tab) => {
    const q = tab.dataset.quarter;
    tab.setAttribute('aria-selected', q === state.selectedQuarter ? 'true' : 'false');
  });
}

function renderAll() {
  updateHeaderState();

  const analytics = computeDashboardAnalytics(
    state.records,
    state.selectedQuarter,
    state.selectedDomain
  );

  renderKpiStrip(analytics);

  const trendContainer = document.getElementById('chart-quarterly-trend');
  if (trendContainer) {
    renderQuarterlyTrendChart(trendContainer, analytics.quarterlySeries, state.selectedQuarter, (q) => {
      state.selectedQuarter = q;
      state.currentPage = 1;
      renderAll();
    });
  }

  const sevContainer = document.getElementById('panel-severity-sla');
  if (sevContainer) {
    renderSeveritySlaPanel(sevContainer, analytics.severityBreakdown);
  }

  const quadContainer = document.getElementById('chart-risk-quadrant');
  if (quadContainer) {
    renderRiskQuadrantChart(quadContainer, analytics.scopedRecords, (recId) => {
      openDetailDrawer(recId);
    });
  }

  const domContainer = document.getElementById('panel-domain-cwe');
  if (domContainer) {
    renderDomainAndCwePanel(domContainer, analytics.domainBreakdown, analytics.topCwes);
  }

  renderSummaryStrips(analytics);
  renderVulnerabilityTable(analytics.scopedRecords);
  refreshIntegrityHash();
}

/* ==========================================================================
   SLIDE-OVER DETAIL DRAWER & LIVE STATUS UPDATE
   ========================================================================== */

function openDetailDrawer(recordId) {
  const rec = state.records.find((r) => r.id === recordId);
  if (!rec) return;

  state.activeDrawerId = rec.id;
  const backdrop = document.getElementById('detail-drawer-backdrop');
  const badgesBox = document.getElementById('drawer-badges');
  const titleEl = document.getElementById('drawer-title');
  const bodyEl = document.getElementById('drawer-body');
  const footerEl = document.getElementById('drawer-footer');

  if (!backdrop || !badgesBox || !titleEl || !bodyEl || !footerEl) return;

  clearNode(badgesBox);
  clearNode(bodyEl);
  clearNode(footerEl);

  const sevClassMap = {
    Critical: 'sev-critical',
    High: 'sev-high',
    Medium: 'sev-medium',
    Low: 'sev-low'
  };

  badgesBox.append(
    el('span', { className: 'cve-id' }, rec.cve),
    el('span', { className: `sev-badge ${sevClassMap[rec.severity]}` }, `${rec.severity} ${rec.cvss.toFixed(1)}`),
    rec.kev ? el('span', { className: 'kev-tag' }, 'CISA KEV') : null
  );

  titleEl.textContent = rec.title;

  const sla = evaluateSla(rec);
  const advisoryUrl = buildAdvisoryUrl(rec.cve);

  const statusSelect = el('select', { className: 'select-input', id: 'drawer-status-select', 'aria-label': 'Perbarui status remediasi' }, [
    el('option', { value: 'open', selected: rec.status === 'open' }, 'Open — Menunggu Patch'),
    el('option', { value: 'in_progress', selected: rec.status === 'in_progress' }, 'In Progress — Sedang Diremediasi'),
    el('option', { value: 'remediated', selected: rec.status === 'remediated' }, 'Remediated — Selesai & Terverifikasi'),
    el('option', { value: 'risk_accepted', selected: rec.status === 'risk_accepted' }, 'Risk Accepted — Kontrol Kompensasi')
  ]);

  bodyEl.append(
    el('div', { className: 'detail-kv-grid' }, [
      el('div', { className: 'detail-kv' }, [
        el('div', { className: 'detail-kv-label' }, 'Periode & ID Internal'),
        el('div', { className: 'detail-kv-val mono' }, `${rec.quarter} ${rec.fiscalYear} · ${rec.id}`)
      ]),
      el('div', { className: 'detail-kv' }, [
        el('div', { className: 'detail-kv-label' }, 'Probabilitas Eksploitasi EPSS'),
        el('div', { className: 'detail-kv-val mono' }, `${(rec.epss * 100).toFixed(1)}%`)
      ]),
      el('div', { className: 'detail-kv' }, [
        el('div', { className: 'detail-kv-label' }, 'Aset Terdampak'),
        el('div', { className: 'detail-kv-val mono' }, rec.assetName)
      ]),
      el('div', { className: 'detail-kv' }, [
        el('div', { className: 'detail-kv-label' }, 'Domain & Tim PIC'),
        el('div', { className: 'detail-kv-val' }, `${rec.assetDomain} · ${rec.owner}`)
      ]),
      el('div', { className: 'detail-kv' }, [
        el('div', { className: 'detail-kv-label' }, 'Tanggal Temuan & Batas SLA'),
        el('div', { className: 'detail-kv-val mono' }, `${rec.discoveredDate} -> ${sla.dueDate}`)
      ]),
      el('div', { className: 'detail-kv' }, [
        el('div', { className: 'detail-kv-label' }, 'Evaluasi SLA'),
        el('div', { className: `detail-kv-val ${sla.isOverdue ? 'sla-overdue' : 'sla-ontrack'}` }, sla.label)
      ])
    ]),
    el('div', { className: 'detail-section' }, [
      el('span', { className: 'detail-section-title' }, 'Klasifikasi Kelemahan & Vektor CVSS v3.1'),
      el('div', { className: 'code-block' }, `${rec.cwe} (${rec.cweName}) | ${rec.vector}`)
    ]),
    el('div', { className: 'detail-section' }, [
      el('span', { className: 'detail-section-title' }, 'Rencana Tindakan Remediasi & Mitigasi'),
      el('p', {}, rec.remediationPlan)
    ]),
    advisoryUrl
      ? el('div', { className: 'detail-section' }, [
          el('span', { className: 'detail-section-title' }, 'Referensi Resmi Eksternal (Tervalidasi HTTPS)'),
          el('a', { href: advisoryUrl, className: 'ext-link' }, `Buka Referensi Resmi ${rec.cve} ↗`)
        ])
      : null,
    el('div', { className: 'detail-section' }, [
      el('label', { className: 'detail-section-title', for: 'drawer-status-select' }, 'Perbarui Status Remediasi'),
      statusSelect
    ])
  );

  const saveBtn = el('button', { type: 'button', className: 'btn btn-primary' }, 'Simpan Perubahan Status');
  saveBtn.addEventListener('click', () => {
    const newStatus = statusSelect.value;
    updateRecordStatus(rec.id, newStatus);
  });

  const cancelBtn = el('button', { type: 'button', className: 'btn btn-subtle' }, 'Tutup');
  cancelBtn.addEventListener('click', closeDetailDrawer);

  footerEl.append(cancelBtn, saveBtn);
  backdrop.hidden = false;
}

function closeDetailDrawer() {
  state.activeDrawerId = null;
  const backdrop = document.getElementById('detail-drawer-backdrop');
  if (backdrop) backdrop.hidden = true;
}

function updateRecordStatus(recordId, nextStatus) {
  const idx = state.records.findIndex((r) => r.id === recordId);
  if (idx === -1) return;

  const existing = state.records[idx];
  const candidate = {
    ...existing,
    status: nextStatus,
    remediatedDate: nextStatus === 'remediated'
      ? (existing.remediatedDate || REFERENCE_DATE_ISO)
      : null
  };

  const validated = validateVulnerabilityRecord(candidate, idx + 1);
  if (!validated.ok) {
    showNotification(validated.error, 'error');
    return;
  }

  const nextRecords = [...state.records];
  nextRecords[idx] = validated.value;
  state.records = nextRecords;
  state.isCustomDataset = true;
  safeStorage.saveDataset(state.records);

  closeDetailDrawer();
  renderAll();
  showNotification(`Status ${validated.value.cve} berhasil diperbarui menjadi ${STATUS_LABELS[nextStatus]}.`, 'success');
}

/* ==========================================================================
   ADD FINDING MODAL
   ========================================================================== */

function openAddModal() {
  const backdrop = document.getElementById('add-modal-backdrop');
  const errBox = document.getElementById('add-form-error');
  const quarterSelect = document.getElementById('add-quarter');
  if (errBox) errBox.hidden = true;
  if (quarterSelect && ALLOWED_QUARTERS.includes(state.selectedQuarter)) {
    quarterSelect.value = state.selectedQuarter;
  }
  if (backdrop) backdrop.hidden = false;
}

function closeAddModal() {
  const backdrop = document.getElementById('add-modal-backdrop');
  if (backdrop) backdrop.hidden = true;
}

function handleAddSubmit(ev) {
  ev.preventDefault();
  const form = ev.currentTarget;
  const errBox = document.getElementById('add-form-error');
  const fd = new FormData(form);

  const cvssNum = Number.parseFloat(String(fd.get('cvss') || '0'));
  const severity = deriveSeverityFromCvss(Number.isFinite(cvssNum) ? cvssNum : 5.0);
  const statusVal = String(fd.get('status') || 'open');
  const discoveredVal = String(fd.get('discoveredDate') || REFERENCE_DATE_ISO);

  const rawRecord = {
    id: `VULN-2026-${String(state.records.length + 500).padStart(4, '0')}`,
    cve: fd.get('cve'),
    title: fd.get('title'),
    quarter: fd.get('quarter'),
    fiscalYear: 2026,
    cvss: fd.get('cvss'),
    severity,
    epss: fd.get('epss'),
    kev: fd.get('kev') === 'true',
    cwe: fd.get('cwe'),
    cweName: fd.get('cweName'),
    assetDomain: fd.get('assetDomain'),
    assetName: fd.get('assetName'),
    owner: fd.get('owner'),
    status: statusVal,
    discoveredDate: discoveredVal,
    slaDays: defaultSlaDaysForSeverity(severity),
    remediatedDate: statusVal === 'remediated' ? discoveredVal : null,
    remediationPlan: fd.get('remediationPlan')
  };

  const result = validateVulnerabilityRecord(rawRecord, state.records.length + 1);
  if (!result.ok) {
    if (errBox) {
      errBox.textContent = result.error;
      errBox.hidden = false;
    }
    return;
  }

  state.records = [result.value, ...state.records];
  state.isCustomDataset = true;
  state.selectedQuarter = result.value.quarter;
  state.currentPage = 1;
  safeStorage.saveDataset(state.records);

  form.reset();
  closeAddModal();
  renderAll();
  showNotification(`Temuan baru ${result.value.cve} (${result.value.severity}) berhasil ditambahkan ke ${result.value.quarter} 2026.`, 'success');
}

/* ==========================================================================
   IMPORT & EXPORT (CSV FORMULA-SAFE + JSON SHA-256 VERIFIED)
   ========================================================================== */

function triggerSafeDownload(filename, mimeType, content) {
  const blob = new Blob([content], { type: mimeType });
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = objectUrl;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}

function exportCsvReport() {
  const analytics = computeDashboardAnalytics(
    state.records,
    state.selectedQuarter,
    state.selectedDomain
  );
  const recordsToExport = getFilteredAndSortedRecords(analytics.scopedRecords);

  const columns = [
    'id',
    'cve',
    'title',
    'quarter',
    'fiscalYear',
    'severity',
    'cvss',
    'epss',
    'kev',
    'cwe',
    'cweName',
    'assetDomain',
    'assetName',
    'owner',
    'status',
    'discoveredDate',
    'slaDays',
    'remediatedDate',
    'remediationPlan'
  ];

  const lines = [columns.map((col) => escapeCsvCell(col)).join(',')];
  for (const rec of recordsToExport) {
    const row = columns.map((col) => escapeCsvCell(rec[col] ?? ''));
    lines.push(row.join(','));
  }

  const periodSlug = state.selectedQuarter.toLowerCase();
  const filename = `vuln-report-fy2026-${periodSlug}-${REFERENCE_DATE_ISO}.csv`;
  triggerSafeDownload(filename, 'text/csv;charset=utf-8', lines.join('\r\n'));
  showNotification(`Laporan CSV (${recordsToExport.length} baris) berhasil diekspor dengan proteksi OWASP Formula Injection.`, 'success');
}

async function exportVerifiedJsonPackage() {
  const analytics = computeDashboardAnalytics(
    state.records,
    state.selectedQuarter,
    state.selectedDomain
  );
  const recordsPayload = getFilteredAndSortedRecords(analytics.scopedRecords);
  const canonicalRecords = JSON.stringify(recordsPayload);
  const recordsDigest = await computeSha256Hex(canonicalRecords);

  const auditBundle = {
    schemaVersion: '1.0.0',
    classification: 'TLP:AMBER',
    generatedAt: new Date().toISOString(),
    referenceDate: REFERENCE_DATE_ISO,
    scope: {
      fiscalYear: 2026,
      quarter: state.selectedQuarter,
      assetDomain: state.selectedDomain
    },
    executiveSummary: analytics.current,
    integrity: {
      algorithm: 'SHA-256',
      recordsCount: recordsPayload.length,
      recordsSha256: recordsDigest
    },
    records: recordsPayload
  };

  const periodSlug = state.selectedQuarter.toLowerCase();
  const filename = `vuln-audit-fy2026-${periodSlug}-${REFERENCE_DATE_ISO}.json`;
  triggerSafeDownload(filename, 'application/json;charset=utf-8', JSON.stringify(auditBundle, null, 2));
  showNotification(`Paket Audit JSON terverifikasi (SHA-256: ${recordsDigest.slice(0, 12)}…) berhasil diunduh.`, 'success');
}

function downloadCsvTemplate() {
  const header = 'cve,title,quarter,fiscalYear,cvss,epss,kev,cwe,cweName,assetDomain,assetName,owner,status,discoveredDate,slaDays,remediatedDate,remediationPlan';
  const sample = '"CVE-2026-39001","Improper Input Validation pada Gateway Pembayaran","Q4","2026","8.1","0.520","false","CWE-20","Improper Input Validation","Core API & Microservices","payment-gateway-prd","Core Payments Squad","open","2026-12-05","15","","Terapkan validasi skema JSON ketat pada endpoint transaksi."';
  triggerSafeDownload('template-impor-kerentanan.csv', 'text/csv;charset=utf-8', `${header}\r\n${sample}`);
}

async function processImportFile() {
  const fileInput = document.getElementById('input-import-file');
  const modeSelect = document.getElementById('select-import-mode');
  const feedback = document.getElementById('import-feedback');
  if (!fileInput || !feedback) return;

  const setFeedback = (msg, isError = true) => {
    feedback.className = isError ? 'notification-bar is-error' : 'notification-bar is-success';
    feedback.textContent = msg;
    feedback.hidden = false;
  };

  const file = fileInput.files?.[0];
  if (!file) {
    setFeedback('Pilih berkas .json atau .csv terlebih dahulu.');
    return;
  }

  if (file.size > MAX_IMPORT_BYTES) {
    setFeedback('Ukuran berkas melebihi batas maksimum 2 MB.');
    return;
  }

  const fileNameLower = file.name.toLowerCase();
  if (!fileNameLower.endsWith('.json') && !fileNameLower.endsWith('.csv')) {
    setFeedback('Format berkas tidak didukung. Gunakan ekstensi .json atau .csv.');
    return;
  }

  try {
    const rawText = await file.text();
    let rawItems = [];

    if (fileNameLower.endsWith('.json')) {
      const parsed = safeJsonParse(rawText);
      rawItems = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.records) ? parsed.records : null;
      if (!rawItems) {
        setFeedback('Struktur JSON harus berupa array objek kerentanan atau objek paket audit dengan properti "records".');
        return;
      }
    } else {
      rawItems = parseCsvSafe(rawText);
    }

    if (rawItems.length === 0 || rawItems.length > MAX_IMPORT_RECORDS) {
      setFeedback(`Jumlah entri harus antara 1 hingga ${MAX_IMPORT_RECORDS} baris.`);
      return;
    }

    const validatedBatch = [];
    for (let i = 0; i < rawItems.length; i += 1) {
      const check = validateVulnerabilityRecord(rawItems[i], i + 1);
      if (!check.ok) {
        setFeedback(check.error);
        return;
      }
      validatedBatch.push(check.value);
    }

    const mode = modeSelect?.value || 'merge';
    if (mode === 'replace') {
      state.records = validatedBatch;
    } else {
      const mergedMap = new Map();
      for (const existing of state.records) {
        mergedMap.set(`${existing.cve}::${existing.assetName}`, existing);
      }
      for (const incoming of validatedBatch) {
        mergedMap.set(`${incoming.cve}::${incoming.assetName}`, incoming);
      }
      state.records = Array.from(mergedMap.values());
    }

    state.isCustomDataset = true;
    state.currentPage = 1;
    safeStorage.saveDataset(state.records);

    fileInput.value = '';
    feedback.hidden = true;
    document.getElementById('import-modal-backdrop').hidden = true;
    renderAll();
    showNotification(`Berhasil mengimpor dan memvalidasi ${validatedBatch.length} entri kerentanan.`, 'success');
  } catch (err) {
    setFeedback(err instanceof Error ? err.message : 'Gagal memproses berkas impor.');
  }
}

/* ==========================================================================
   EVENT WIRING & INITIALIZATION
   ========================================================================== */

function bindEvents() {
  // Quarter Tabs
  document.querySelectorAll('.quarter-tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      const q = tab.dataset.quarter;
      if (q) {
        state.selectedQuarter = q;
        state.currentPage = 1;
        renderAll();
      }
    });
  });

  // Asset Domain Scope
  document.getElementById('select-domain-scope')?.addEventListener('change', (ev) => {
    state.selectedDomain = ev.target.value;
    state.currentPage = 1;
    renderAll();
  });

  // Table Filters & Search
  document.getElementById('input-search-vuln')?.addEventListener('input', (ev) => {
    state.searchQuery = sanitizePlainText(ev.target.value, 100);
    state.currentPage = 1;
    renderAll();
  });

  document.getElementById('filter-severity')?.addEventListener('change', (ev) => {
    state.severityFilter = ev.target.value;
    state.currentPage = 1;
    renderAll();
  });

  document.getElementById('filter-status')?.addEventListener('change', (ev) => {
    state.statusFilter = ev.target.value;
    state.currentPage = 1;
    renderAll();
  });

  document.getElementById('filter-triage')?.addEventListener('change', (ev) => {
    state.triageFilter = ev.target.value;
    state.currentPage = 1;
    renderAll();
  });

  document.getElementById('btn-reset-filters')?.addEventListener('click', () => {
    state.searchQuery = '';
    state.severityFilter = 'ALL';
    state.statusFilter = 'ALL';
    state.triageFilter = 'ALL';
    state.currentPage = 1;

    const searchEl = document.getElementById('input-search-vuln');
    const sevEl = document.getElementById('filter-severity');
    const statEl = document.getElementById('filter-status');
    const triEl = document.getElementById('filter-triage');
    if (searchEl) searchEl.value = '';
    if (sevEl) sevEl.value = 'ALL';
    if (statEl) statEl.value = 'ALL';
    if (triEl) triEl.value = 'ALL';
    renderAll();
  });

  // Sorting
  document.querySelectorAll('.sort-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const field = btn.dataset.sort;
      if (!field) return;
      if (state.sortField === field) {
        state.sortDir = state.sortDir === 'desc' ? 'asc' : 'desc';
      } else {
        state.sortField = field;
        state.sortDir = field === 'sla' || field === 'cve' ? 'asc' : 'desc';
      }
      renderAll();
    });
  });

  // Pagination
  document.getElementById('btn-prev-page')?.addEventListener('click', () => {
    if (state.currentPage > 1) {
      state.currentPage -= 1;
      renderAll();
    }
  });

  document.getElementById('btn-next-page')?.addEventListener('click', () => {
    state.currentPage += 1;
    renderAll();
  });

  // Theme Toggle
  document.getElementById('btn-toggle-theme')?.addEventListener('click', () => {
    state.theme = state.theme === 'dark' ? 'light' : 'dark';
    safeStorage.setTheme(state.theme);
    applyTheme();
  });

  // Notification close
  document.getElementById('btn-close-notification')?.addEventListener('click', hideNotification);

  // Add Finding Modal
  document.getElementById('btn-open-add')?.addEventListener('click', openAddModal);
  document.getElementById('btn-close-add-modal')?.addEventListener('click', closeAddModal);
  document.getElementById('btn-cancel-add')?.addEventListener('click', closeAddModal);
  document.getElementById('form-add-vuln')?.addEventListener('submit', handleAddSubmit);

  // Import Modal
  const importBackdrop = document.getElementById('import-modal-backdrop');
  document.getElementById('btn-open-import')?.addEventListener('click', () => {
    const fb = document.getElementById('import-feedback');
    if (fb) fb.hidden = true;
    if (importBackdrop) importBackdrop.hidden = false;
  });
  document.getElementById('btn-close-import-modal')?.addEventListener('click', () => {
    if (importBackdrop) importBackdrop.hidden = true;
  });
  document.getElementById('btn-download-template')?.addEventListener('click', downloadCsvTemplate);
  document.getElementById('btn-process-import')?.addEventListener('click', processImportFile);

  // Export & Print
  document.getElementById('btn-export-csv')?.addEventListener('click', exportCsvReport);
  document.getElementById('btn-export-json')?.addEventListener('click', exportVerifiedJsonPackage);
  document.getElementById('btn-print-report')?.addEventListener('click', () => {
    globalThis.print?.();
  });

  // Security Posture Modal & Purge
  const secBackdrop = document.getElementById('security-modal-backdrop');
  document.getElementById('btn-open-security')?.addEventListener('click', () => {
    refreshIntegrityHash();
    if (secBackdrop) secBackdrop.hidden = false;
  });
  document.getElementById('btn-close-security-modal')?.addEventListener('click', () => {
    if (secBackdrop) secBackdrop.hidden = true;
  });
  document.getElementById('btn-done-security-modal')?.addEventListener('click', () => {
    if (secBackdrop) secBackdrop.hidden = true;
  });
  document.getElementById('btn-purge-local-data')?.addEventListener('click', () => {
    safeStorage.purgeAll();
    state.records = getBaselineDataset();
    state.isCustomDataset = false;
    state.currentPage = 1;
    if (secBackdrop) secBackdrop.hidden = true;
    renderAll();
    showNotification('Storage lokal telah dibersihkan dan dataset dikembalikan ke baseline FY 2026.', 'info');
  });

  // Detail Drawer close
  document.getElementById('btn-close-drawer')?.addEventListener('click', closeDetailDrawer);

  // Backdrop click dismissal
  for (const id of ['detail-drawer-backdrop', 'add-modal-backdrop', 'import-modal-backdrop', 'security-modal-backdrop']) {
    const node = document.getElementById(id);
    node?.addEventListener('click', (ev) => {
      if (ev.target === node) {
        node.hidden = true;
      }
    });
  }

  // Global Escape key handler
  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape') {
      closeDetailDrawer();
      closeAddModal();
      if (importBackdrop) importBackdrop.hidden = true;
      if (secBackdrop) secBackdrop.hidden = true;
    }
  });
}

document.addEventListener('DOMContentLoaded', () => {
  initTheme();
  initDataset();
  bindEvents();
  renderAll();
});
