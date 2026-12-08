/**
 * Pure SVG Telemetry & Risk Visualization Engine
 * - Built strictly with createElementNS (svgEl) & safe DOM (el)
 * - Zero innerHTML, zero inline style attributes, 100% CSP 'self' compliant
 */

import { clearNode, el, svgEl } from './security.js';

/**
 * Render a horizontal multi-segment SVG meter bar without inline CSS width styles.
 * segments: Array<{ value: number, fillClass: string }>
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
  const padLeft = 42;
  const padRight = 24;
  const padTop = 22;
  const padBottom = 38;
  const plotW = svgW - padLeft - padRight;
  const plotH = svgH - padTop - padBottom;

  const maxVal = Math.max(
    10,
    ...quarterlySeries.map((d) => Math.max(d.discovered, d.remediated, d.cumulativeBacklog))
  );
  const niceMax = Math.ceil(maxVal / 4) * 4;

  const nodes = [];

  // Horizontal grid lines & Y-axis ticks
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

    // Active quarter highlight backdrop
    if (isSelected) {
      nodes.push(
        svgEl('rect', {
          x: (groupX + 10).toFixed(1),
          y: padTop - 8,
          width: (groupWidth - 20).toFixed(1),
          height: plotH + 14,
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
        'aria-label': `${item.quarter} 2026: ${item.discovered} temuan, ${item.remediated} diremediasi, MTTR ${item.mttrDays} hari`
      },
      [
        svgEl('title', {}, `${item.quarter} 2026 — Temuan: ${item.discovered} | Diremediasi: ${item.remediated} | Backlog Kumulatif: ${item.cumulativeBacklog} | MTTR: ${item.mttrDays}h`),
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

  // Cumulative backlog trend line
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
        [svgEl('title', {}, `Backlog Akhir ${pt.quarter}: ${pt.val} temuan aktif`)]
      )
    );
  }

  const svg = svgEl(
    'svg',
    {
      viewBox: `0 0 ${svgW} ${svgH}`,
      className: 'chart-svg',
      role: 'img',
      'aria-label': 'Grafik perbandingan temuan baru, remediasi, dan backlog kerentanan per kuartal Q1 hingga Q4 2026'
    },
    nodes
  );

  container.appendChild(svg);
}

/**
 * Chart 2: Severity x SLA Compliance & MTTR Telemetry Breakdown
 */
export function renderSeveritySlaPanel(container, severityBreakdown) {
  clearNode(container);
  const list = el('div', { className: 'telemetry-list' });

  const sevBadgeClass = {
    Critical: 'sev-critical',
    High: 'sev-high',
    Medium: 'sev-medium',
    Low: 'sev-low'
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
      `${row.severity}: ${row.remediated} selesai, ${row.onTrackActive} aktif sesuai SLA, ${row.overdueActive} lewat SLA`
    );

    const itemNode = el('div', { className: 'telemetry-row' }, [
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
        el('span', {}, `Selesai: ${row.remediated}`),
        el('span', {}, `Aktif Sesuai SLA: ${row.onTrackActive} | Risiko Diterima: ${row.accepted}`)
      ])
    ]);

    list.appendChild(itemNode);
  }

  container.appendChild(list);
}

/**
 * Chart 3: CVSS vs EPSS Tactical Risk Prioritization Quadrant Matrix
 */
export function renderRiskQuadrantChart(container, records, onSelectRecord) {
  clearNode(container);

  const svgW = 620;
  const svgH = 265;
  const padLeft = 46;
  const padRight = 22;
  const padTop = 18;
  const padBottom = 38;
  const plotW = svgW - padLeft - padRight;
  const plotH = svgH - padTop - padBottom;

  // Quadrant thresholds: CVSS = 7.0 (High/Critical), EPSS = 0.50 (50% probability)
  const splitX = padLeft + (7.0 / 10.0) * plotW;
  const splitY = padTop + plotH - 0.5 * plotH;

  const nodes = [
    // P1 top-right danger zone shading (CVSS >= 7.0 & EPSS >= 50%)
    svgEl('rect', {
      x: splitX.toFixed(1),
      y: padTop,
      width: (padLeft + plotW - splitX).toFixed(1),
      height: (splitY - padTop).toFixed(1),
      rx: 4,
      className: 'svg-quadrant-p1',
      opacity: '0.75'
    }),
    // Outer plot border
    svgEl('rect', {
      x: padLeft,
      y: padTop,
      width: plotW,
      height: plotH,
      rx: 4,
      fill: 'none',
      className: 'chart-grid-line'
    }),
    // Quadrant divider lines
    svgEl('line', {
      x1: splitX.toFixed(1),
      y1: padTop,
      x2: splitX.toFixed(1),
      y2: padTop + plotH,
      className: 'svg-quadrant-line',
      'stroke-width': '1',
      'stroke-dasharray': '4 3'
    }),
    svgEl('line', {
      x1: padLeft,
      y1: splitY.toFixed(1),
      x2: padLeft + plotW,
      y2: splitY.toFixed(1),
      className: 'svg-quadrant-line',
      'stroke-width': '1',
      'stroke-dasharray': '4 3'
    }),
    // Quadrant semantic labels
    svgEl('text', { x: splitX + 8, y: padTop + 16, className: 'svg-muted-text' }, 'P1: Remediasi Segera'),
    svgEl('text', { x: padLeft + 8, y: padTop + 16, className: 'svg-muted-text' }, 'P2: Pantau Eksploitasi'),
    svgEl('text', { x: splitX + 8, y: padTop + plotH - 8, className: 'svg-muted-text' }, 'P2: Hardening Terjadwal'),
    svgEl('text', { x: padLeft + 8, y: padTop + plotH - 8, className: 'svg-muted-text' }, 'P3: Pemeliharaan Rutin')
  ];

  // X-axis ticks (CVSS 0, 2, 4, 6, 7, 8, 10)
  for (const cvssTick of [0, 2, 4, 6, 7, 8, 10]) {
    const x = padLeft + (cvssTick / 10) * plotW;
    nodes.push(
      svgEl(
        'text',
        {
          x: x.toFixed(1),
          y: padTop + plotH + 16,
          'text-anchor': 'middle',
          className: 'chart-axis-text'
        },
        cvssTick.toFixed(1)
      )
    );
  }
  nodes.push(
    svgEl(
      'text',
      {
        x: padLeft + plotW / 2,
        y: svgH - 4,
        'text-anchor': 'middle',
        className: 'svg-muted-text'
      },
      'Skor Dasar CVSS v3.1 (0.0 – 10.0)'
    )
  );

  // Y-axis ticks (EPSS 0%, 25%, 50%, 75%, 100%)
  for (const epssTick of [0, 0.25, 0.5, 0.75, 1.0]) {
    const y = padTop + plotH - epssTick * plotH;
    nodes.push(
      svgEl(
        'text',
        {
          x: padLeft - 8,
          y: (y + 4).toFixed(1),
          'text-anchor': 'end',
          className: 'chart-axis-text'
        },
        `${Math.round(epssTick * 100)}%`
      )
    );
  }

  const fillBySev = {
    Critical: 'svg-fill-critical',
    High: 'svg-fill-high',
    Medium: 'svg-fill-medium',
    Low: 'svg-fill-low'
  };

  // Plot findings (remediated slightly translucent, active solid & prominent)
  for (const rec of records) {
    const cx = padLeft + (rec.cvss / 10) * plotW;
    const cy = padTop + plotH - rec.epss * plotH;
    const isActive = rec.status === 'open' || rec.status === 'in_progress';
    const radius = rec.kev ? 7 : isActive ? 5.8 : 4.5;

    if (rec.kev && isActive) {
      nodes.push(
        svgEl('circle', {
          cx: cx.toFixed(1),
          cy: cy.toFixed(1),
          r: '10.5',
          fill: 'none',
          className: 'svg-stroke-critical',
          'stroke-width': '1.4',
          opacity: '0.65'
        })
      );
    }

    const dot = svgEl(
      'circle',
      {
        cx: cx.toFixed(1),
        cy: cy.toFixed(1),
        r: String(radius),
        className: `scatter-node ${fillBySev[rec.severity] || 'svg-fill-low'} svg-stroke-surface`,
        'stroke-width': '1.6',
        opacity: isActive ? '0.96' : '0.42',
        tabindex: '0',
        role: 'button',
        'aria-label': `${rec.cve} (${rec.severity}): CVSS ${rec.cvss}, EPSS ${(rec.epss * 100).toFixed(1)}%, Status ${rec.status}`
      },
      [
        svgEl(
          'title',
          {},
          `${rec.cve} [${rec.status.toUpperCase()}] — ${rec.title}\nCVSS: ${rec.cvss} | EPSS: ${(rec.epss * 100).toFixed(1)}%${rec.kev ? ' | CISA KEV' : ''}\nKlik untuk detail teknis`
        )
      ]
    );

    dot.addEventListener('click', () => onSelectRecord(rec.id));
    dot.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        onSelectRecord(rec.id);
      }
    });

    nodes.push(dot);
  }

  const svg = svgEl(
    'svg',
    {
      viewBox: `0 0 ${svgW} ${svgH}`,
      className: 'chart-svg',
      role: 'img',
      'aria-label': 'Matriks kuadran risiko CVSS terhadap probabilitas eksploitasi EPSS'
    },
    nodes
  );

  container.appendChild(svg);
}

/**
 * Chart 4: Asset Domain Remediation Progress & Top CWE Weakness Root Causes
 */
export function renderDomainAndCwePanel(container, domainBreakdown, topCwes) {
  clearNode(container);

  const list = el('div', { className: 'telemetry-list' });
  for (const dom of domainBreakdown) {
    const meter = createMeterSvg(
      [
        { value: dom.remediated, fillClass: 'svg-fill-remediated' },
        { value: Math.max(0, dom.active - dom.overdue), fillClass: 'svg-fill-medium' },
        { value: dom.overdue, fillClass: 'svg-fill-critical' }
      ],
      Math.max(1, dom.total),
      `${dom.domain}: ${dom.remediationRate}% diremediasi`
    );

    list.appendChild(
      el('div', { className: 'telemetry-row' }, [
        el('div', { className: 'telemetry-row-top' }, [
          el('span', { className: 'telemetry-name' }, dom.domain),
          el('span', { className: 'telemetry-metrics' }, [
            el('span', {}, `${dom.active} aktif / ${dom.total} total`),
            el('span', {}, `${dom.remediationRate}% selesai`)
          ])
        ]),
        meter
      ])
    );
  }

  const cweGrid = el('div', { className: 'cwe-tags-grid' });
  for (const item of topCwes) {
    cweGrid.appendChild(
      el('div', { className: 'cwe-item' }, [
        el('div', {}, [
          el('span', { className: 'cwe-code' }, item.cwe),
          el('span', { className: 'vuln-meta-sub' }, ` · ${item.name}`)
        ]),
        el('span', { className: 'mono detail-kv-label' }, `${item.count}x`)
      ])
    );
  }

  container.appendChild(list);
  if (topCwes.length > 0) {
    container.appendChild(cweGrid);
  }
}
