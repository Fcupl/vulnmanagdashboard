/**
 * Vulnerability Management Dashboard — Main Application Controller
 * 13-Column Enterprise Quarterly VA Matrix Format | Strict CSP ('self') | Safe DOM Rendering
 */

import {
  ALLOWED_QUARTERS,
  MAX_IMPORT_BYTES,
  MAX_IMPORT_RECORDS,
  clearNode,
  computeSha256Hex,
  defaultSlaDaysForSeverity,
  deriveHighestSeverity,
  el,
  escapeCsvCell,
  maskEmailDisplay,
  maskTargetDisplay,
  parseCsvSafe,
  parseExcelTsvSafe,
  safeJsonParse,
  safeStorage,
  sanitizeMultilineText,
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
  renderQuarterlyTrendChart,
  renderServiceExposureChart,
  renderSeveritySlaPanel,
  renderTopFindingsAndTargetsPanel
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
  in_progress: 'On Progress',
  remediated: 'Closed',
  risk_accepted: 'Risk Accepted'
});

const PAGE_SIZE = 10;

const state = {
  records: [],
  isCustomDataset: false,
  datasetSha256: '',
  selectedQuarter: 'Q4',
  selectedService: 'ALL',
  searchQuery: '',
  severityFilter: 'ALL',
  statusFilter: 'ALL',
  triageFilter: 'ALL',
  sortField: 'no',
  sortDir: 'asc',
  currentPage: 1,
  activeDrawerId: null,
  isMasked: false,
  isFullExcelView: true,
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
      ? `Dataset: Workspace Lokal (${state.records.length} baris VA)`
      : `Dataset: Baseline FY 2026 (${state.records.length} baris VA)`;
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

function syncServiceSelectOptions(allServiceNames) {
  const select = document.getElementById('select-service-scope');
  if (!select) return;

  const currentVal = state.selectedService;
  clearNode(select);
  select.appendChild(el('option', { value: 'ALL', selected: currentVal === 'ALL' }, 'Seluruh Services / Product'));

  for (const svc of allServiceNames) {
    select.appendChild(el('option', { value: svc, selected: currentVal === svc }, svc));
  }
  if (currentVal !== 'ALL' && !allServiceNames.includes(currentVal)) {
    state.selectedService = 'ALL';
    select.value = 'ALL';
  }
}

function renderKpiStrip(analytics) {
  const container = document.getElementById('kpi-strip');
  if (!container) return;
  clearNode(container);

  const cur = analytics.current;
  const prev = analytics.previous;
  const prevQ = analytics.previousQuarter;

  // 1. Active Findings across Open & On-Progress Assets
  const cardActive = el('article', { className: 'kpi-card', id: 'kpi-card-active' }, [
    el('div', { className: 'kpi-header' }, [
      el('span', { className: 'kpi-label' }, 'Temuan Aktif (Open & On Progress)'),
      buildDeltaBadge(cur.activeFindings, prev?.activeFindings, prevQ, true, '')
    ]),
    el('div', { className: 'kpi-value-row' }, [
      el('div', {}, [
        el('span', { className: 'kpi-value' }, String(cur.activeFindings)),
        el('span', { className: 'kpi-unit' }, `/ ${cur.totalFindings} temuan`)
      ])
    ]),
    el('div', { className: 'kpi-footer' }, [
      createMeterSvg(
        [
          { value: cur.activeBySeverity.Critical, fillClass: 'svg-fill-critical' },
          { value: cur.activeBySeverity.High, fillClass: 'svg-fill-high' },
          { value: cur.activeBySeverity.Medium, fillClass: 'svg-fill-medium' }
        ],
        Math.max(1, cur.activeFindings),
        'Proporsi keparahan temuan aktif'
      ),
      el('div', { className: 'kpi-caption' }, [
        el('span', {}, `${cur.activeAssets} aset aktif (${cur.openAssets} Open · ${cur.inProgressAssets} WIP)`),
        el('span', { className: 'mono' }, `${cur.activeBySeverity.Critical}C/${cur.activeBySeverity.High}H/${cur.activeBySeverity.Medium}M`)
      ])
    ])
  ]);

  // 2. Quarterly Remediation Rate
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
        el('span', {}, `${cur.remediatedFindings} temuan closed (${cur.closedAssets} aset)`),
        el('span', {}, `${cur.acceptedFindings} diterima`)
      ])
    ])
  ]);

  // 3. Active Critical & High Exposure
  const critHighActive = cur.activeBySeverity.Critical + cur.activeBySeverity.High;
  const prevCritHigh = prev ? (prev.activeBySeverity.Critical + prev.activeBySeverity.High) : null;
  const cardCritHigh = el('article', { className: 'kpi-card', id: 'kpi-card-kev' }, [
    el('div', { className: 'kpi-header' }, [
      el('span', { className: 'kpi-label' }, 'Eksposur Critical & High Aktif'),
      buildDeltaBadge(critHighActive, prevCritHigh, prevQ, true, '')
    ]),
    el('div', { className: 'kpi-value-row' }, [
      el('div', {}, [
        el('span', { className: 'kpi-value' }, String(critHighActive)),
        el('span', { className: 'kpi-unit' }, `(${cur.activeBySeverity.Critical} Crit · ${cur.activeBySeverity.High} High)`)
      ])
    ]),
    el('div', { className: 'kpi-footer' }, [
      createMeterSvg(
        [
          { value: cur.activeBySeverity.Critical, fillClass: 'svg-fill-critical' },
          { value: cur.activeBySeverity.High, fillClass: 'svg-fill-high' }
        ],
        Math.max(1, cur.totalFindings),
        'Proporsi temuan Critical dan High aktif'
      ),
      el('div', { className: 'kpi-caption' }, [
        el('span', {}, `Total periode: ${cur.totalBySeverity.Critical}C · ${cur.totalBySeverity.High}H`),
        el('span', {}, 'SLA <= 7–15h')
      ])
    ])
  ]);

  // 4. Average MTTR
  const cardMttr = el('article', { className: 'kpi-card', id: 'kpi-card-mttr' }, [
    el('div', { className: 'kpi-header' }, [
      el('span', { className: 'kpi-label' }, 'Rata-rata MTTR Penutupan VA'),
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
        el('span', {}, cur.mttrDays <= 14 ? 'Sesuai SLA' : 'Perlu eskalasi')
      ])
    ])
  ]);

  // 5. SLA Compliance & Affected IP/URL Scope
  const cardSla = el('article', { className: 'kpi-card', id: 'kpi-card-sla' }, [
    el('div', { className: 'kpi-header' }, [
      el('span', { className: 'kpi-label' }, 'Kepatuhan SLA & Target IP/URL'),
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
        cur.overdueActiveAssets > 0
          ? el('span', { className: 'sla-overdue' }, `${cur.overdueActiveAssets} aset overdue`)
          : el('span', { className: 'sla-ontrack' }, '0 aset overdue'),
        el('span', { className: 'mono' }, `${cur.uniqueTargetsActive}/${cur.uniqueTargetsTotal} IP·URL aktif`)
      ])
    ])
  ]);

  container.append(cardActive, cardRemediation, cardCritHigh, cardMttr, cardSla);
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
      el('span', {}, `Akumulasi FY26: ${totalFyDiscovered} temuan ditemukan · ${totalFyRemediated} closed`),
      el('span', { className: 'mono' }, `Tren MTTR Q1 (${q1Mttr}h) -> Q4 (${q4Mttr}h)`)
    );
  }

  const svcSummary = document.getElementById('service-exposure-summary');
  if (svcSummary) {
    clearNode(svcSummary);
    svcSummary.append(
      el('span', {}, `Cakupan target: ${analytics.current.uniqueTargetsTotal} IP Address / URL unik pada ${analytics.current.totalAssets} laporan aset`),
      state.selectedService !== 'ALL'
        ? el('span', { className: 'mono' }, `Filter aktif: ${state.selectedService}`)
        : el('span', {}, 'Klik layanan di atas untuk memfilter')
    );
  }
}

function getFilteredAndSortedRecords(scopedRecords) {
  const query = state.searchQuery.trim().toLowerCase();

  const filtered = scopedRecords.filter((rec) => {
    if (state.severityFilter === 'Critical' && rec.critical <= 0) return false;
    if (state.severityFilter === 'High' && rec.high <= 0) return false;
    if (state.severityFilter === 'Medium' && rec.medium <= 0) return false;

    if (state.statusFilter === 'ACTIVE') {
      if (rec.status !== 'open' && rec.status !== 'in_progress') return false;
    } else if (state.statusFilter !== 'ALL' && rec.status !== state.statusFilter) {
      return false;
    }

    if (state.triageFilter === 'OVERDUE') {
      const sla = evaluateSla(rec);
      if (rec.status === 'remediated' || rec.status === 'risk_accepted' || !sla.isOverdue) {
        return false;
      }
    }

    if (query) {
      const findingsText = rec.findings.map((f) => f.display).join(' ');
      const targetsText = rec.targets.join(' ');
      const haystack = `${rec.serviceProduct} ${rec.assetName} ${targetsText} ${rec.reportName} ${findingsText} ${rec.actionPlan} ${rec.additionalDoc} ${rec.emailPic} ${rec.quarter}`.toLowerCase();
      if (!haystack.includes(query)) return false;
    }

    return true;
  });

  const dir = state.sortDir === 'asc' ? 1 : -1;
  filtered.sort((a, b) => {
    if (state.sortField === 'critical') {
      return (
        (a.critical - b.critical) * dir ||
        (a.high - b.high) * dir ||
        (a.medium - b.medium) * dir
      );
    }
    if (state.sortField === 'high') {
      return (a.high - b.high) * dir || (a.critical - b.critical) * dir;
    }
    if (state.sortField === 'medium') {
      return (a.medium - b.medium) * dir || (a.high - b.high) * dir;
    }
    return (a.no - b.no) * dir;
  });

  return filtered;
}

function renderSeverityCountCell(count, badgeClass) {
  if (count <= 0) {
    return el('td', { className: 'count-cell count-zero' }, '0');
  }
  return el('td', { className: 'count-cell' }, [
    el('span', { className: `sev-badge ${badgeClass}` }, String(count))
  ]);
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

  const totalShownFindings = filtered.reduce((acc, r) => acc + r.totalFindings, 0);
  if (countSubtitle) {
    countSubtitle.textContent = `Menampilkan ${filtered.length} baris laporan aset (${totalShownFindings} total temuan kerentanan) — klik baris untuk detail lengkap & update status`;
  }

  for (const key of ['no', 'critical', 'high', 'medium']) {
    const ind = document.getElementById(`sort-ind-${key}`);
    if (ind) {
      ind.textContent = state.sortField === key ? (state.sortDir === 'asc' ? '▲' : '▼') : '';
    }
  }

  if (pageItems.length === 0) {
    tbody.appendChild(
      el('tr', {}, [
        el('td', { colspan: '13', className: 'empty-state' }, 'Tidak ada baris laporan VA yang cocok dengan filter pencarian saat ini.')
      ])
    );
  } else {
    pageItems.forEach((rec, idxOnPage) => {
      const displayNo = startIdx + idxOnPage + 1;
      const sla = evaluateSla(rec);

      // Column 5: IP Address / URL chips (inert plain text via textContent, masked when privacy mode active)
      const targetChips = el('div', { className: 'target-chip-list' });
      const visibleTargets = state.isFullExcelView ? rec.targets : rec.targets.slice(0, 2);
      for (const t of visibleTargets) {
        const label = state.isMasked ? maskTargetDisplay(t) : t;
        targetChips.appendChild(el('span', { className: 'target-chip', title: label }, label));
      }
      if (!state.isFullExcelView && rec.targets.length > 2) {
        targetChips.appendChild(
          el('span', { className: 'finding-more-tag' }, `+${rec.targets.length - 2} target lainnya`)
        );
      }

      // Column 9: Link Report (safe validated HTTPS link if available & unmasked)
      const shownReportName = state.isMasked
        ? rec.reportName.replace(/__[^_]+__/g, '__***__')
        : rec.reportName;
      let reportNode;
      if (rec.reportUrl && !state.isMasked) {
        const link = el('a', { href: rec.reportUrl, className: 'ext-link mono' }, shownReportName);
        link.addEventListener('click', (ev) => ev.stopPropagation());
        reportNode = link;
      } else {
        reportNode = el('span', { className: 'mono vuln-meta-sub' }, shownReportName);
      }

      // Column 10: Multiline Vulnerability bulleted list
      const bulletList = el('ul', { className: 'findings-bullet-list' });
      const maxFindingsToShow = state.isFullExcelView ? rec.findings.length : 3;
      for (const f of rec.findings.slice(0, maxFindingsToShow)) {
        bulletList.appendChild(el('li', { className: 'finding-bullet-item' }, f.display));
      }
      const findingsContainer = el('div', {}, [bulletList]);
      if (!state.isFullExcelView && rec.findings.length > 3) {
        findingsContainer.appendChild(
          el('div', { className: 'finding-more-tag' }, `+${rec.findings.length - 3} temuan lainnya`)
        );
      }

      // Column 13: Email_PIC
      const shownEmail = state.isMasked ? maskEmailDisplay(rec.emailPic) : rec.emailPic;

      const row = el(
        'tr',
        {
          className: 'vuln-row',
          tabindex: '0',
          'aria-label': `Baris ${displayNo}: ${rec.serviceProduct} — ${rec.assetName}`
        },
        [
          // 1. No
          el('td', { className: 'col-no mono' }, [
            el('div', { className: 'vuln-title-text' }, String(displayNo)),
            el('div', { className: 'vuln-meta-sub' }, rec.quarter)
          ]),
          // 2. Status + SLA aging
          el('td', {}, [
            el('div', { className: 'cve-cell' }, [
              el('span', { className: `status-badge status-${rec.status}` }, STATUS_LABELS[rec.status] || rec.status),
              el('span', { className: sla.isOverdue ? 'sla-overdue' : 'sla-ontrack' }, sla.label)
            ])
          ]),
          // 3. Services / Product
          el('td', {}, [
            el('div', { className: 'vuln-title-text' }, rec.serviceProduct)
          ]),
          // 4. Asset Name
          el('td', {}, [
            el('div', { className: 'vuln-title-text' }, rec.assetName),
            el('div', { className: 'vuln-meta-sub mono' }, `Tgl: ${rec.discoveredDate}`)
          ]),
          // 5. IP Address / URL
          el('td', {}, [targetChips]),
          // 6, 7, 8. Vulnerability Counts: Critical | High | Medium
          renderSeverityCountCell(rec.critical, 'sev-critical'),
          renderSeverityCountCell(rec.high, 'sev-high'),
          renderSeverityCountCell(rec.medium, 'sev-medium'),
          // 9. Link Report
          el('td', { className: 'report-link-cell' }, [reportNode]),
          // 10. Vulnerability (Detailed Findings List)
          el('td', { className: 'findings-cell' }, [findingsContainer]),
          // 11. Action Plan
          el('td', { className: 'action-plan-cell' }, [
            el('div', { className: state.isFullExcelView ? '' : 'action-plan-compact' }, rec.actionPlan)
          ]),
          // 12. Doc Tambahan
          el('td', { className: 'doc-cell' }, [
            rec.additionalDocUrl && !state.isMasked
              ? (() => {
                  const docLink = el('a', { href: rec.additionalDocUrl, className: 'ext-link' }, rec.additionalDoc);
                  docLink.addEventListener('click', (ev) => ev.stopPropagation());
                  return docLink;
                })()
              : el('span', {}, rec.additionalDoc)
          ]),
          // 13. Email_PIC
          el('td', { className: 'pic-cell' }, shownEmail)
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
    });
  }

  if (pageSummary) {
    const from = filtered.length === 0 ? 0 : startIdx + 1;
    const to = Math.min(filtered.length, startIdx + PAGE_SIZE);
    pageSummary.textContent = `Baris ${from}–${to} dari ${filtered.length} laporan aset`;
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
    const scopeSuffix = state.selectedService === 'ALL' ? 'Seluruh Services / Product' : state.selectedService;
    subtitle.textContent = `${QUARTER_LABELS[state.selectedQuarter] || QUARTER_LABELS.Q4} · Layanan: ${scopeSuffix}`;
  }

  document.querySelectorAll('.quarter-tab').forEach((tab) => {
    const q = tab.dataset.quarter;
    tab.setAttribute('aria-selected', q === state.selectedQuarter ? 'true' : 'false');
  });

  const maskBtn = document.getElementById('btn-toggle-mask');
  const maskLabel = document.getElementById('mask-btn-label');
  if (maskBtn && maskLabel) {
    maskBtn.setAttribute('aria-pressed', state.isMasked ? 'true' : 'false');
    maskBtn.classList.toggle('btn-active-toggle', state.isMasked);
    maskLabel.textContent = state.isMasked ? 'Tampilkan IP/URL' : 'Samarkan IP/URL';
  }

  const densityLabel = document.getElementById('density-btn-label');
  if (densityLabel) {
    densityLabel.textContent = state.isFullExcelView
      ? 'Tampilan: Penuh (Excel)'
      : 'Tampilan: Ringkas';
  }
}

function renderAll() {
  const analytics = computeDashboardAnalytics(
    state.records,
    state.selectedQuarter,
    state.selectedService
  );

  syncServiceSelectOptions(analytics.allServiceNames);
  updateHeaderState();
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

  const svcContainer = document.getElementById('panel-service-exposure');
  if (svcContainer) {
    renderServiceExposureChart(svcContainer, analytics.serviceBreakdown, state.selectedService, (svc) => {
      state.selectedService = svc;
      state.currentPage = 1;
      renderAll();
    });
  }

  const hotspotsContainer = document.getElementById('panel-hotspots-findings');
  if (hotspotsContainer) {
    renderTopFindingsAndTargetsPanel(
      hotspotsContainer,
      analytics.topFindings,
      analytics.topTargets,
      state.isMasked
    );
  }

  renderSummaryStrips(analytics);
  renderVulnerabilityTable(analytics.scopedRecords);
  refreshIntegrityHash();
}

/* ==========================================================================
   SLIDE-OVER DETAIL DRAWER & LIVE STATUS / ACTION PLAN UPDATE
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

  badgesBox.append(
    el('span', { className: 'cve-id' }, `${rec.quarter} ${rec.fiscalYear} · ${rec.serviceProduct}`),
    rec.critical > 0 ? el('span', { className: 'sev-badge sev-critical' }, `Critical: ${rec.critical}`) : null,
    rec.high > 0 ? el('span', { className: 'sev-badge sev-high' }, `High: ${rec.high}`) : null,
    rec.medium > 0 ? el('span', { className: 'sev-badge sev-medium' }, `Medium: ${rec.medium}`) : null
  );

  titleEl.textContent = rec.assetName;

  const sla = evaluateSla(rec);

  // Affected IP Address / URL list + Safe Copy button
  const targetChipsBox = el('div', { className: 'target-chip-list' });
  for (const t of rec.targets) {
    const shown = state.isMasked ? maskTargetDisplay(t) : t;
    targetChipsBox.appendChild(el('span', { className: 'target-chip' }, shown));
  }

  const copyTargetsBtn = el('button', { type: 'button', className: 'btn btn-subtle' }, 'Salin IP Address / URL');
  copyTargetsBtn.addEventListener('click', async () => {
    const payload = state.isMasked
      ? rec.targets.map(maskTargetDisplay).join('\n')
      : rec.targets.join('\n');
    try {
      await globalThis.navigator?.clipboard?.writeText(payload);
      showNotification('Daftar IP Address / URL berhasil disalin ke clipboard.', 'success');
    } catch {
      showNotification('Clipboard tidak diizinkan pada konteks browser ini.', 'error');
    }
  });

  // Full bulleted findings list
  const findingsUl = el('ul', { className: 'findings-bullet-list' });
  for (const f of rec.findings) {
    findingsUl.appendChild(el('li', { className: 'finding-bullet-item' }, f.display));
  }

  const statusSelect = el('select', { className: 'select-input', id: 'drawer-status-select' }, [
    el('option', { value: 'open', selected: rec.status === 'open' }, 'Open — Belum Selesai'),
    el('option', { value: 'in_progress', selected: rec.status === 'in_progress' }, 'On Progress — Dalam Pengerjaan'),
    el('option', { value: 'remediated', selected: rec.status === 'remediated' }, 'Closed — Selesai & Re-test Lulus'),
    el('option', { value: 'risk_accepted', selected: rec.status === 'risk_accepted' }, 'Risk Accepted — Exception Disetujui')
  ]);

  const docInput = el('input', {
    type: 'text',
    className: 'text-input',
    id: 'drawer-doc-input',
    maxlength: '200',
    value: rec.additionalDoc
  });

  const planTextarea = el('textarea', {
    className: 'form-textarea',
    id: 'drawer-plan-input',
    maxlength: '800'
  });
  planTextarea.value = rec.actionPlan;

  const shownEmail = state.isMasked ? maskEmailDisplay(rec.emailPic) : rec.emailPic;

  bodyEl.append(
    el('div', { className: 'detail-section' }, [
      el('div', { className: 'telemetry-row-top' }, [
        el('span', { className: 'detail-section-title' }, `IP Address / URL Terdampak (${rec.targets.length})`),
        copyTargetsBtn
      ]),
      targetChipsBox
    ]),
    el('div', { className: 'detail-kv-grid' }, [
      el('div', { className: 'detail-kv' }, [
        el('div', { className: 'detail-kv-label' }, 'Email_PIC'),
        el('div', { className: 'detail-kv-val mono' }, shownEmail)
      ]),
      el('div', { className: 'detail-kv' }, [
        el('div', { className: 'detail-kv-label' }, 'Evaluasi SLA'),
        el('div', { className: `detail-kv-val ${sla.isOverdue ? 'sla-overdue' : 'sla-ontrack'}` }, `${sla.label} (Target ${sla.dueDate})`)
      ]),
      el('div', { className: 'detail-kv' }, [
        el('div', { className: 'detail-kv-label' }, 'Tanggal Report VA'),
        el('div', { className: 'detail-kv-val mono' }, rec.discoveredDate)
      ]),
      el('div', { className: 'detail-kv' }, [
        el('div', { className: 'detail-kv-label' }, 'Total Temuan Aset'),
        el('div', { className: 'detail-kv-val mono' }, `${rec.totalFindings} (${rec.critical}C / ${rec.high}H / ${rec.medium}M)`)
      ])
    ]),
    el('div', { className: 'detail-section' }, [
      el('span', { className: 'detail-section-title' }, 'Link Report'),
      rec.reportUrl && !state.isMasked
        ? el('a', { href: rec.reportUrl, className: 'ext-link mono' }, `${rec.reportName} ↗`)
        : el('div', { className: 'code-block' }, state.isMasked ? rec.reportName.replace(/__[^_]+__/g, '__***__') : rec.reportName)
    ]),
    el('div', { className: 'detail-section' }, [
      el('span', { className: 'detail-section-title' }, `Daftar Rincian Vulnerability (${rec.findings.length} item)`),
      findingsUl
    ]),
    el('div', { className: 'detail-section' }, [
      el('label', { className: 'detail-section-title', for: 'drawer-status-select' }, 'Perbarui Status Remediasi'),
      statusSelect
    ]),
    el('div', { className: 'detail-section' }, [
      el('label', { className: 'detail-section-title', for: 'drawer-plan-input' }, 'Action Plan'),
      planTextarea
    ]),
    el('div', { className: 'detail-section' }, [
      el('label', { className: 'detail-section-title', for: 'drawer-doc-input' }, 'Doc Tambahan (Tiket / Bukti Remediasi)'),
      docInput
    ])
  );

  const saveBtn = el('button', { type: 'button', className: 'btn btn-primary' }, 'Simpan Pembaruan');
  saveBtn.addEventListener('click', () => {
    updateAssessmentRow(rec.id, {
      status: statusSelect.value,
      actionPlan: planTextarea.value,
      additionalDoc: docInput.value
    });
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

function updateAssessmentRow(recordId, patch) {
  const idx = state.records.findIndex((r) => r.id === recordId);
  if (idx === -1) return;

  const existing = state.records[idx];
  const nextStatus = patch.status || existing.status;
  const candidate = {
    ...existing,
    targets: [...existing.targets],
    findings: existing.findings.map((f) => f.display).join('\n'),
    status: nextStatus,
    actionPlan: sanitizeMultilineText(patch.actionPlan ?? existing.actionPlan, 800),
    additionalDoc: sanitizePlainText(patch.additionalDoc ?? existing.additionalDoc, 200),
    remediatedDate: nextStatus === 'remediated'
      ? (existing.remediatedDate || REFERENCE_DATE_ISO)
      : null
  };

  const validated = validateVulnerabilityRecord(candidate, existing.no);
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
  showNotification(`Baris VA "${validated.value.assetName}" diperbarui ke status ${STATUS_LABELS[nextStatus]}.`, 'success');
}

/* ==========================================================================
   ADD VA ASSESSMENT MODAL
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

  const critNum = Number.parseInt(String(fd.get('critical') || '0'), 10) || 0;
  const highNum = Number.parseInt(String(fd.get('high') || '0'), 10) || 0;
  const medNum = Number.parseInt(String(fd.get('medium') || '0'), 10) || 0;
  const highest = deriveHighestSeverity(critNum, highNum, medNum);
  const statusVal = String(fd.get('status') || 'open');
  const discoveredVal = String(fd.get('discoveredDate') || REFERENCE_DATE_ISO);

  const rawRecord = {
    id: `VA-2026-${String(state.records.length + 501).padStart(3, '0')}`,
    quarter: fd.get('quarter'),
    fiscalYear: 2026,
    status: statusVal,
    serviceProduct: fd.get('serviceProduct'),
    assetName: fd.get('assetName'),
    targets: fd.get('targets'),
    critical: critNum,
    high: highNum,
    medium: medNum,
    reportName: fd.get('reportName') || `Report_${sanitizePlainText(fd.get('assetName'), 40)}_${discoveredVal}.pdf`,
    reportUrl: fd.get('reportUrl'),
    findings: fd.get('findings'),
    actionPlan: fd.get('actionPlan'),
    additionalDoc: fd.get('additionalDoc') || '-',
    emailPic: fd.get('emailPic'),
    discoveredDate: discoveredVal,
    slaDays: defaultSlaDaysForSeverity(highest),
    remediatedDate: statusVal === 'remediated' ? discoveredVal : null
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
  showNotification(`Laporan VA "${result.value.assetName}" berhasil ditambahkan ke ${result.value.quarter} 2026.`, 'success');
}

/* ==========================================================================
   DIRECT EXCEL TSV PASTE + CSV / JSON IMPORT & EXPORT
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
    state.selectedService
  );
  const recordsToExport = getFilteredAndSortedRecords(analytics.scopedRecords);

  // Exact Excel column alignment (+ Quarter for multi-quarter tracking)
  const headers = [
    'No',
    'Quarter',
    'Status',
    'Services / Product',
    'Asset Name',
    'IP Address / URL',
    'Critical',
    'High',
    'Medium',
    'Link Report',
    'Vulnerability',
    'Action Plan',
    'Doc Tambahan',
    'Email_PIC'
  ];

  const lines = [headers.map((h) => escapeCsvCell(h)).join(',')];
  recordsToExport.forEach((rec, idx) => {
    const targetsJoined = (state.isMasked ? rec.targets.map(maskTargetDisplay) : rec.targets).join('\n');
    const findingsJoined = rec.findings.map((f) => `- ${f.display}`).join('\n');
    const emailOut = state.isMasked ? maskEmailDisplay(rec.emailPic) : rec.emailPic;

    const row = [
      idx + 1,
      `${rec.quarter} ${rec.fiscalYear}`,
      STATUS_LABELS[rec.status] || rec.status,
      rec.serviceProduct,
      rec.assetName,
      targetsJoined,
      rec.critical,
      rec.high,
      rec.medium,
      rec.reportName,
      findingsJoined,
      rec.actionPlan,
      rec.additionalDoc,
      emailOut
    ];
    lines.push(row.map((val) => escapeCsvCell(val)).join(','));
  });

  const periodSlug = state.selectedQuarter.toLowerCase();
  const filename = `va-matrix-fy2026-${periodSlug}-${REFERENCE_DATE_ISO}.csv`;
  triggerSafeDownload(filename, 'text/csv;charset=utf-8', lines.join('\r\n'));
  showNotification(`Matriks CSV Excel (${recordsToExport.length} baris aset) berhasil diekspor dengan proteksi OWASP Formula Injection.`, 'success');
}

async function exportVerifiedJsonPackage() {
  const analytics = computeDashboardAnalytics(
    state.records,
    state.selectedQuarter,
    state.selectedService
  );
  const recordsPayload = getFilteredAndSortedRecords(analytics.scopedRecords);
  const canonicalRecords = JSON.stringify(recordsPayload);
  const recordsDigest = await computeSha256Hex(canonicalRecords);

  const auditBundle = {
    schemaVersion: '2.0.0-va-matrix',
    classification: 'TLP:AMBER',
    generatedAt: new Date().toISOString(),
    referenceDate: REFERENCE_DATE_ISO,
    scope: {
      fiscalYear: 2026,
      quarter: state.selectedQuarter,
      serviceProduct: state.selectedService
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
  const filename = `va-audit-fy2026-${periodSlug}-${REFERENCE_DATE_ISO}.json`;
  triggerSafeDownload(filename, 'application/json;charset=utf-8', JSON.stringify(auditBundle, null, 2));
  showNotification(`Paket Audit JSON terverifikasi (SHA-256: ${recordsDigest.slice(0, 12)}…) berhasil diunduh.`, 'success');
}

function downloadCsvTemplate() {
  const headers = [
    'No',
    'Status',
    'Services / Product',
    'Asset Name',
    'IP Address / URL',
    'Critical',
    'High',
    'Medium',
    'Link Report',
    'Vulnerability',
    'Action Plan',
    'Doc Tambahan',
    'Email_PIC'
  ];
  const sampleRow = [
    '1',
    'Open',
    'Payment Gateway',
    'CDE Reporting / PG Cloud CDE',
    'https://pg-cde.corp.example/, 203.0.113.14:443',
    '0',
    '1',
    '12',
    'Report_https__pg-cde.corp.example__2026-11-26.pdf',
    '-ADNS Blind SSRF (1)\nCheck for SRI (Subresource Integrity) support (3)\nCookie with Insecure or Improper or Missing SameSite attribute (3)',
    'Terapkan egress DNS filtering, SRI sha384, serta flag cookie Secure & SameSite=Strict.',
    'JIRA-PG-2104',
    'pg-cde-secops@corp.example'
  ];
  const content = [
    headers.map(escapeCsvCell).join(','),
    sampleRow.map(escapeCsvCell).join(',')
  ].join('\r\n');
  triggerSafeDownload('template-matriks-va-excel.csv', 'text/csv;charset=utf-8', content);
}

async function processImportOrExcelPaste() {
  const pasteBox = document.getElementById('textarea-excel-paste');
  const fileInput = document.getElementById('input-import-file');
  const modeSelect = document.getElementById('select-import-mode');
  const quarterSelect = document.getElementById('select-import-quarter');
  const feedback = document.getElementById('import-feedback');
  if (!feedback) return;

  const setFeedback = (msg, isError = true) => {
    feedback.className = isError ? 'notification-bar is-error' : 'notification-bar is-success';
    feedback.textContent = msg;
    feedback.hidden = false;
  };

  const defaultQuarter = quarterSelect?.value || 'Q4';
  const pastedText = pasteBox?.value?.trim() || '';
  const file = fileInput?.files?.[0];

  if (!pastedText && !file) {
    setFeedback('Tempel baris dari Excel pada kotak teks ATAU pilih berkas .csv / .json terlebih dahulu.');
    return;
  }

  try {
    let rawItems = [];

    if (pastedText) {
      rawItems = parseExcelTsvSafe(pastedText, defaultQuarter);
    } else if (file) {
      if (file.size > MAX_IMPORT_BYTES) {
        setFeedback('Ukuran berkas melebihi batas maksimum 2 MB.');
        return;
      }
      const lowerName = file.name.toLowerCase();
      if (!lowerName.endsWith('.json') && !lowerName.endsWith('.csv')) {
        setFeedback('Format berkas tidak didukung. Gunakan ekstensi .csv atau .json.');
        return;
      }
      const rawText = await file.text();
      if (lowerName.endsWith('.json')) {
        const parsed = safeJsonParse(rawText);
        rawItems = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.records) ? parsed.records : null;
        if (!rawItems) {
          setFeedback('Struktur JSON harus berupa array objek VA atau paket audit dengan properti "records".');
          return;
        }
      } else {
        rawItems = parseCsvSafe(rawText, defaultQuarter);
      }
    }

    if (rawItems.length === 0 || rawItems.length > MAX_IMPORT_RECORDS) {
      setFeedback(`Jumlah baris harus antara 1 hingga ${MAX_IMPORT_RECORDS}.`);
      return;
    }

    const validatedBatch = [];
    for (let i = 0; i < rawItems.length; i += 1) {
      const item = { quarter: defaultQuarter, ...rawItems[i] };
      // Clean Quarter format if exported as "Q4 2026"
      if (typeof item.quarter === 'string' && /^Q[1-4]\s+\d{4}$/i.test(item.quarter.trim())) {
        const [qPart, yPart] = item.quarter.trim().split(/\s+/);
        item.quarter = qPart.toUpperCase();
        item.fiscalYear = Number.parseInt(yPart, 10);
      }
      const check = validateVulnerabilityRecord(item, i + 1);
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
        mergedMap.set(`${existing.quarter}::${existing.serviceProduct}::${existing.assetName}`, existing);
      }
      for (const incoming of validatedBatch) {
        mergedMap.set(`${incoming.quarter}::${incoming.serviceProduct}::${incoming.assetName}`, incoming);
      }
      state.records = Array.from(mergedMap.values());
    }

    state.isCustomDataset = true;
    state.selectedQuarter = validatedBatch[0]?.quarter || defaultQuarter;
    state.currentPage = 1;
    safeStorage.saveDataset(state.records);

    if (pasteBox) pasteBox.value = '';
    if (fileInput) fileInput.value = '';
    feedback.hidden = true;
    document.getElementById('import-modal-backdrop').hidden = true;
    renderAll();
    showNotification(`Berhasil memvalidasi dan memuat ${validatedBatch.length} baris laporan VA ke ruang kerja lokal.`, 'success');
  } catch (err) {
    setFeedback(err instanceof Error ? err.message : 'Gagal memproses data impor.');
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

  // Services / Product Scope
  document.getElementById('select-service-scope')?.addEventListener('change', (ev) => {
    state.selectedService = ev.target.value;
    state.currentPage = 1;
    renderAll();
  });

  // Search & Filters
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

  document.getElementById('btn-toggle-density')?.addEventListener('click', () => {
    state.isFullExcelView = !state.isFullExcelView;
    renderAll();
  });

  document.getElementById('btn-toggle-mask')?.addEventListener('click', () => {
    state.isMasked = !state.isMasked;
    renderAll();
    if (state.activeDrawerId) {
      openDetailDrawer(state.activeDrawerId);
    }
  });

  document.getElementById('btn-reset-filters')?.addEventListener('click', () => {
    state.searchQuery = '';
    state.severityFilter = 'ALL';
    state.statusFilter = 'ALL';
    state.triageFilter = 'ALL';
    state.selectedService = 'ALL';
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
        state.sortDir = field === 'no' ? 'asc' : 'desc';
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

  // Add Row Modal
  document.getElementById('btn-open-add')?.addEventListener('click', openAddModal);
  document.getElementById('btn-close-add-modal')?.addEventListener('click', closeAddModal);
  document.getElementById('btn-cancel-add')?.addEventListener('click', closeAddModal);
  document.getElementById('form-add-vuln')?.addEventListener('submit', handleAddSubmit);

  // Import / Paste Excel Modal
  const importBackdrop = document.getElementById('import-modal-backdrop');
  document.getElementById('btn-open-import')?.addEventListener('click', () => {
    const fb = document.getElementById('import-feedback');
    const qSel = document.getElementById('select-import-quarter');
    if (fb) fb.hidden = true;
    if (qSel && ALLOWED_QUARTERS.includes(state.selectedQuarter)) {
      qSel.value = state.selectedQuarter;
    }
    if (importBackdrop) importBackdrop.hidden = false;
  });
  document.getElementById('btn-close-import-modal')?.addEventListener('click', () => {
    if (importBackdrop) importBackdrop.hidden = true;
  });
  document.getElementById('btn-download-template')?.addEventListener('click', downloadCsvTemplate);
  document.getElementById('btn-process-import')?.addEventListener('click', processImportOrExcelPaste);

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
