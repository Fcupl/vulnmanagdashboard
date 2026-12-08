/**
 * Pure SVG Telemetry & Quarterly VA Risk Visualization Engine
 * - Built strictly with createElementNS (svgEl) & safe DOM (el)
 * - Zero innerHTML, zero inline style attributes, 100% CSP 'self' compliant
 */

import { clearNode, el, maskTargetDisplay, svgEl } from './security.js';

/**
 * Render a horizontal multi-segment SVG meter bar without inline CSS width styles.
 */
export function createMeterSvg(segments, total, ariaLabel) {
  const width = 300;
  const height = 8;
  const track = svgEl('rect', {
    x: 0,
    y: 0,
    width,
    height,
    rx: 4,
    className: 'svg-fill-track'
  });

  const children = [track];
  if (total > 0) {
    let cursorX = 0;
    for (const seg of segments) {
      if (!seg.value || seg.value <= 0) continue;
      const segW = Math.max(2, (seg.value / total) * width);
      const boundedW = Math.min(width - cursorX, segW);
      if (boundedW > 0) {
        children.push(
          svgEl('rect', {
            x: Number(cursorX.toFixed(2)),
            y: 0,
            width: Number(boundedW.toFixed(2)),
            height,
            className: seg.fillClass
          })
        );
        cursorX += boundedW;
      }
    }
  }

  return svgEl(
    'svg',
    {
      viewBox: `0 0 ${width} ${height}`,
      preserveAspectRatio: 'none',
      className: 'kpi-meter-svg',
      role: 'img',
      'aria-label': ariaLabel
    },
    children
  );
}

/**
 * Chart 1: Quarterly Discovery vs Remediation & Cumulative Backlog Trend (Q1-Q4)
 */
export function renderQuarterlyTrendChart(container, quarterlySeries, selectedQuarter, onSelectQuarter) {
  clearNode(container);

  const svgW = 640;
  const svgH = 250;
  const padLeft = 44;
  const padRight = 24;
  const padTop = 24;
  const padBottom = 38;
  const plotW = svgW - padLeft - padRight;
  const plotH = svgH - padTop - padBottom;

  const maxVal = Math.max(
    12,
    ...quarterlySeries.map((d) => Math.max(d.discovered, d.remediated, d.cumulativeBacklog))
  );
  const niceMax = Math.ceil(maxVal / 5) * 5;

  const nodes = [];

  const steps = 4;
  for (let i = 0; i <= steps; i += 1) {
    const val = Math.round((niceMax / steps) * i);
    const y = padTop + plotH - (i / steps) * plotH;
    nodes.push(
      svgEl('line', {
        x1: padLeft,
        y1: y.toFixed(1),
        x2: svgW - padRight,
        y2: y.toFixed(1),
        className: 'chart-grid-line'
      }),
      svgEl(
        'text',
        {
          x: padLeft - 10,
          y: (y + 4).toFixed(1),
          'text-anchor': 'end',
          className: 'chart-axis-text'
        },
        String(val)
      )
    );
  }

  const groupWidth = plotW / quarterlySeries.length;
  const barW = 28;
  const barGap = 8;
  const linePoints = [];

  quarterlySeries.forEach((item, idx) => {
    const groupX = padLeft + idx * groupWidth;
    const centerX = groupX + groupWidth / 2;
    const isSelected = selectedQuarter === item.quarter;

    if (isSelected) {
      nodes.push(
        svgEl('rect', {
          x: (groupX + 10).toFixed(1),
          y: padTop - 10,
          width: (groupWidth - 20).toFixed(1),
          height: plotH + 16,
          rx: 8,
          className: 'svg-fill-accent-soft svg-stroke-accent',
          'stroke-width': '1'
        })
      );
    }

    const discH = (item.discovered / niceMax) * plotH;
    const remH = (item.remediated / niceMax) * plotH;

    const discX = centerX - barW - barGap / 2;
    const discY = padTop + plotH - discH;
    const remX = centerX + barGap / 2;
    const remY = padTop + plotH - remH;

    const groupEl = svgEl(
      'g',
      {
        className: 'chart-bar-interactive',
        tabindex: '0',
        role: 'button',
        'aria-label': `${item.quarter} 2026: ${item.discovered} temuan pada ${item.totalAssets} aset, ${item.remediated} closed`
      },
      [
        svgEl(
          'title',
          {},
          `${item.quarter} 2026 (${item.totalAssets} Laporan Aset) — Total Temuan: ${item.discovered} | Closed: ${item.remediated} | Backlog Aktif Kumulatif: ${item.cumulativeBacklog} | MTTR: ${item.mttrDays}h`
        ),
        svgEl('rect', {
          x: discX.toFixed(1),
          y: discY.toFixed(1),
          width: barW,
          height: Math.max(2, discH).toFixed(1),
          rx: 4,
          className: 'svg-fill-discovered'
        }),
        svgEl(
          'text',
          {
            x: (discX + barW / 2).toFixed(1),
            y: (discY - 5).toFixed(1),
            'text-anchor': 'middle',
            className: 'chart-axis-text'
          },
          String(item.discovered)
        ),
        svgEl('rect', {
          x: remX.toFixed(1),
          y: remY.toFixed(1),
          width: barW,
          height: Math.max(2, remH).toFixed(1),
          rx: 4,
          className: 'svg-fill-remediated'
        }),
        svgEl(
          'text',
          {
            x: (remX + barW / 2).toFixed(1),
            y: (remY - 5).toFixed(1),
            'text-anchor': 'middle',
            className: 'chart-axis-text'
          },
          String(item.remediated)
        ),
        svgEl(
          'text',
          {
            x: centerX.toFixed(1),
            y: svgH - 12,
            'text-anchor': 'middle',
            className: 'chart-label-bold'
          },
          `${item.quarter} 2026`
        )
      ]
    );

    groupEl.addEventListener('click', () => onSelectQuarter(item.quarter));
    groupEl.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        onSelectQuarter(item.quarter);
      }
    });

    nodes.push(groupEl);

    const backlogY = padTop + plotH - (item.cumulativeBacklog / niceMax) * plotH;
    linePoints.push({ x: centerX, y: backlogY, val: item.cumulativeBacklog, quarter: item.quarter });
  });

  if (linePoints.length > 1) {
    const pathD = linePoints
      .map((pt, i) => `${i === 0 ? 'M' : 'L'} ${pt.x.toFixed(1)} ${pt.y.toFixed(1)}`)
      .join(' ');
    nodes.push(
      svgEl('path', {
        d: pathD,
        fill: 'none',
        className: 'svg-stroke-backlog',
        'stroke-width': '2.2',
        'stroke-dasharray': '5 3'
      })
    );
  }

  for (const pt of linePoints) {
    nodes.push(
      svgEl(
        'circle',
        {
          cx: pt.x.toFixed(1),
          cy: pt.y.toFixed(1),
          r: '4.5',
          className: 'svg-fill-backlog svg-stroke-surface',
          'stroke-width': '2'
        },
        [svgEl('title', {}, `Backlog Aktif Akhir ${pt.quarter}: ${pt.val} temuan`)]
      )
    );
  }

  container.appendChild(
    svgEl(
      'svg',
      {
        viewBox: `0 0 ${svgW} ${svgH}`,
        className: 'chart-svg',
        role: 'img',
        'aria-label': 'Grafik perbandingan jumlah kerentanan ditemukan, closed, dan backlog aktif per kuartal Q1 hingga Q4 2026'
      },
      nodes
    )
  );
}

/**
 * Chart 2: Severity (Critical / High / Medium) x SLA Compliance & MTTR Telemetry Breakdown
 */
export function renderSeveritySlaPanel(container, severityBreakdown) {
  clearNode(container);
  const list = el('div', { className: 'telemetry-list' });

  const sevBadgeClass = {
    Critical: 'sev-critical',
    High: 'sev-high',
    Medium: 'sev-medium'
  };

  for (const row of severityBreakdown) {
    const mttrLabel = row.mttrDays !== null
      ? `MTTR ${row.mttrDays}h / SLA ${row.slaTargetDays}h`
      : `Target SLA <= ${row.slaTargetDays}h`;

    const meter = createMeterSvg(
      [
        { value: row.remediated, fillClass: 'svg-fill-good' },
        { value: row.onTrackActive, fillClass: 'svg-fill-medium' },
        { value: row.overdueActive, fillClass: 'svg-fill-critical' },
        { value: row.accepted, fillClass: 'svg-fill-neutral' }
      ],
      Math.max(1, row.total),
      `${row.severity}: ${row.remediated} closed, ${row.onTrackActive} aktif sesuai SLA, ${row.overdueActive} overdue`
    );

    list.appendChild(
      el('div', { className: 'telemetry-row' }, [
        el('div', { className: 'telemetry-row-top' }, [
          el('div', { className: 'telemetry-name' }, [
            el('span', { className: `sev-badge ${sevBadgeClass[row.severity]}` }, row.severity),
            el('span', { className: 'mono vuln-meta-sub' }, `${row.total} temuan`)
          ]),
          el('div', { className: 'telemetry-metrics' }, [
            el('span', {}, mttrLabel),
            row.overdueActive > 0
              ? el('span', { className: 'sla-overdue' }, `${row.overdueActive} overdue`)
              : el('span', { className: 'sla-ontrack' }, '0 overdue')
          ])
        ]),
        meter,
        el('div', { className: 'kpi-caption' }, [
          el('span', {}, `Closed: ${row.remediated}`),
          el('span', {}, `On-Track: ${row.onTrackActive} | Risk Accepted: ${row.accepted}`)
        ])
      ])
    );
  }

  container.appendChild(list);
}

/**
 * Chart 3: Services / Product Stacked Risk Exposure Chart (Critical | High | Medium)
 */
export function renderServiceExposureChart(container, serviceBreakdown, selectedService, onSelectService) {
  clearNode(container);

  if (serviceBreakdown.length === 0) {
    container.appendChild(el('div', { className: 'empty-state' }, 'Belum ada data Services / Product pada periode ini.'));
    return;
  }

  const maxTotal = Math.max(1, ...serviceBreakdown.map((s) => s.totalFindings));
  const list = el('div', { className: 'telemetry-list' });

  for (const svc of serviceBreakdown) {
    const isFocused = selectedService === svc.serviceProduct;
    const meter = createMeterSvg(
      [
        { value: svc.criticalTotal, fillClass: 'svg-fill-critical' },
        { value: svc.highTotal, fillClass: 'svg-fill-high' },
        { value: svc.mediumTotal, fillClass: 'svg-fill-medium' }
      ],
      maxTotal,
      `${svc.serviceProduct}: ${svc.criticalTotal} Critical, ${svc.highTotal} High, ${svc.mediumTotal} Medium`
    );

    const rowBtn = el(
      'div',
      {
        className: `telemetry-row service-row-interactive${isFocused ? ' is-selected-row' : ''}`,
        tabindex: '0',
        role: 'button',
        'aria-label': `Filter layanan ${svc.serviceProduct}`
      },
      [
        el('div', { className: 'telemetry-row-top' }, [
          el('div', { className: 'telemetry-name' }, [
            el('span', {}, svc.serviceProduct),
            el('span', { className: 'mono vuln-meta-sub' }, `${svc.totalAssets} aset`)
          ]),
          el('div', { className: 'telemetry-metrics' }, [
            el('span', { className: 'sev-inline-c' }, `${svc.criticalTotal}C`),
            el('span', { className: 'sev-inline-h' }, `${svc.highTotal}H`),
            el('span', { className: 'sev-inline-m' }, `${svc.mediumTotal}M`),
            el('span', {}, `· ${svc.activeFindings} aktif / ${svc.totalFindings} total`)
          ])
        ]),
        meter
      ]
    );

    const toggleSvc = () => {
      const next = selectedService === svc.serviceProduct ? 'ALL' : svc.serviceProduct;
      onSelectService(next);
    };

    rowBtn.addEventListener('click', toggleSvc);
    rowBtn.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        toggleSvc();
      }
    });

    list.appendChild(rowBtn);
  }

  container.appendChild(list);
}

/**
 * Chart 4: Top Recurring Vulnerability Findings & Exposed IP Address / URL Targets
 */
export function renderTopFindingsAndTargetsPanel(container, topFindings, topTargets, isMasked) {
  clearNode(container);

  const wrap = el('div', { className: 'telemetry-list' });

  // Top Exposed IP Address / URL Targets
  const targetsHeader = el('div', { className: 'detail-section-title' }, 'Target IP Address / URL Paling Terdampak');
  wrap.appendChild(targetsHeader);

  const targetsList = el('div', { className: 'hotspot-list' });
  for (const item of topTargets) {
    const shownTarget = isMasked ? maskTargetDisplay(item.target) : item.target;
    targetsList.appendChild(
      el('div', { className: 'cwe-item' }, [
        el('div', { className: 'hotspot-target-info' }, [
          el('span', { className: 'cwe-code' }, shownTarget),
          el('span', { className: 'vuln-meta-sub' }, `${item.serviceProduct} · ${item.assetName}`)
        ]),
        el(
          'span',
          { className: item.activeFindings > 0 ? 'sla-overdue' : 'sla-ontrack' },
          item.activeFindings > 0 ? `${item.activeFindings} aktif` : `${item.totalFindings} closed`
        )
      ])
    );
  }
  wrap.appendChild(targetsList);

  // Top Recurring Vulnerability Names from multiline Vulnerability column
  if (topFindings.length > 0) {
    wrap.appendChild(
      el('div', { className: 'detail-section-title section-divider-top' }, 'Temuan Vulnerability Paling Sering Muncul')
    );
    const findingsGrid = el('div', { className: 'hotspot-list' });
    for (const f of topFindings.slice(0, 4)) {
      findingsGrid.appendChild(
        el('div', { className: 'cwe-item' }, [
          el('span', { className: 'finding-rank-title' }, f.title),
          el('span', { className: 'mono detail-kv-label' }, `${f.totalInstances}x (${f.affectedAssets} aset)`)
        ])
      );
    }
    wrap.appendChild(findingsGrid);
  }

  container.appendChild(wrap);
}
