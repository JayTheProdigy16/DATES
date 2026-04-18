/**
 * EVAA Executive Command Center
 * Loads KPIs, narrative, and charts for the executive overview page.
 *
 * Security: All dynamic values use textContent (never innerHTML).
 * Charts require Chart.js loaded via CDN in base.html and
 * EVAA_CHART_COLORS from chart-config.js.
 */
(function () {
  'use strict';

  // ---------------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------------

  /**
   * Fetch JSON from a URL, returning parsed data or null on failure.
   */
  async function fetchJSON(url) {
    try {
      var resp = await fetch(url);
      if (!resp.ok) return null;
      return await resp.json();
    } catch (e) {
      console.debug('[executive] fetch failed:', url, e);
      return null;
    }
  }

  /**
   * Set textContent of an element found by ID. No-op if element missing.
   */
  function setText(id, text) {
    var el = document.getElementById(id);
    if (el) el.textContent = text;
  }

  /**
   * Format a number for display:
   *  - null/undefined -> '--'
   *  - >= 1000 -> toLocaleString (e.g. 1,234)
   *  - otherwise -> String(n)
   */
  function formatNumber(n) {
    if (n === null || n === undefined) return '--';
    if (typeof n === 'number' && n >= 1000) return n.toLocaleString();
    return String(n);
  }

  // Keep chart instances so we can destroy on re-render
  var trendChartInstance = null;
  var verdictChartInstance = null;

  // ---------------------------------------------------------------------------
  // KPIs & Narrative (Zone 1 + Zone 2)
  // ---------------------------------------------------------------------------

  /**
   * Fire three API requests in parallel, populate KPI cards and narrative.
   * Returns { legitimacy } for use by chart rendering.
   */
  async function loadKPIs() {
    var results = await Promise.allSettled([
      fetchJSON('/api/dashboard/executive-narrative?days=7'),
      fetchJSON('/api/dashboard/cost?days=7'),
      fetchJSON('/api/ai-analytics/threat-legitimacy'),
    ]);

    var narrative = results[0].status === 'fulfilled' ? results[0].value : null;
    var cost = results[1].status === 'fulfilled' ? results[1].value : null;
    var legitimacy = results[2].status === 'fulfilled' ? results[2].value : null;

    var metrics = (narrative && narrative.metrics) ? narrative.metrics : {};

    // --- KPI 1: Tickets Processed ---
    var ticketsProcessed = metrics.tickets_processed;
    if (ticketsProcessed === undefined || ticketsProcessed === null) {
      ticketsProcessed = cost ? cost.tickets_processed : null;
    }
    setText('kpi-tickets-value', formatNumber(ticketsProcessed));
    setText('kpi-tickets-sub', 'this week');

    // --- KPI 2: False Positives Caught ---
    var fpsCaught = metrics.fps_caught;
    if (fpsCaught === undefined || fpsCaught === null) {
      fpsCaught = legitimacy ? legitimacy.false_positive_count : null;
    }
    setText('kpi-fps-value', formatNumber(fpsCaught));
    var fpsHours = (typeof fpsCaught === 'number') ? Math.round(fpsCaught * 15 / 60 * 10) / 10 : 0;
    setText('kpi-fps-sub', 'saving ' + fpsHours + ' analyst-hours');

    // --- KPI 3: Hours Saved ---
    var hoursSaved = metrics.hours_saved;
    if (hoursSaved === undefined || hoursSaved === null) {
      hoursSaved = cost ? cost.hours_saved : null;
    }
    setText('kpi-hours-value', formatNumber(hoursSaved));
    var laborSavings = metrics.labor_savings_usd;
    if (laborSavings === undefined || laborSavings === null) {
      laborSavings = cost ? cost.labor_savings_usd : null;
    }
    var laborDisplay = (typeof laborSavings === 'number')
      ? '$' + laborSavings.toLocaleString()
      : '$--';
    setText('kpi-hours-sub', laborDisplay + ' in labor costs');

    // --- KPI 4: ROI ---
    var roiPct = metrics.roi_pct;
    if (roiPct === undefined || roiPct === null) {
      roiPct = cost ? cost.roi_percent : null;
    }
    var roiDisplay = '--%';
    if (typeof roiPct === 'number') {
      roiDisplay = roiPct > 9999 ? '>9,999%' : Math.round(roiPct).toLocaleString() + '%';
    }
    setText('kpi-roi-value', roiDisplay);
    setText('kpi-roi-sub', 'AI cost vs labor savings');

    // --- KPI 5: Verdict Confidence ---
    var avgConfidence = metrics.avg_confidence;
    var confDisplay = (typeof avgConfidence === 'number') ? Math.round(avgConfidence) + '%' : '--%';
    setText('kpi-accuracy-value', confDisplay);

    var accuracyCard = document.getElementById('kpi-accuracy');
    if (accuracyCard) {
      accuracyCard.classList.remove('tier-high', 'tier-mid', 'tier-low');
      if (typeof avgConfidence === 'number') {
        if (avgConfidence >= 85) {
          accuracyCard.classList.add('tier-high');
        } else if (avgConfidence >= 70) {
          accuracyCard.classList.add('tier-mid');
        } else {
          accuracyCard.classList.add('tier-low');
        }
      }
    }

    // --- Zone 2: Narrative ---
    if (narrative && narrative.narrative) {
      setText('narrative-text', narrative.narrative);
    }
    if (narrative && narrative.generated_at) {
      try {
        var genDate = new Date(narrative.generated_at);
        setText('narrative-meta', 'Generated ' + genDate.toLocaleString());
      } catch (e) {
        setText('narrative-meta', 'Generated ' + narrative.generated_at);
      }
    }

    return { legitimacy: legitimacy };
  }

  // ---------------------------------------------------------------------------
  // Charts (Zone 3)
  // ---------------------------------------------------------------------------

  /**
   * Render a line chart showing ticket volume trend over time.
   */
  function renderTrendChart(trendData) {
    var canvas = document.getElementById('chart-trend');
    if (!canvas || typeof Chart === 'undefined') return;

    var trend = (trendData && trendData.trend) ? trendData.trend : [];
    if (trend.length === 0) return;

    var colors = (typeof EVAA_CHART_COLORS !== 'undefined') ? EVAA_CHART_COLORS : {};

    // Extract labels (short day names) and values (sum of all severity counts)
    var labels = [];
    var values = [];
    for (var i = 0; i < trend.length; i++) {
      var entry = trend[i];
      // Parse date to get short day name
      try {
        var d = new Date(entry.date + 'T00:00:00');
        labels.push(d.toLocaleDateString('en-US', { weekday: 'short' }));
      } catch (e) {
        labels.push(entry.date || '');
      }
      // Sum all severity counts
      var total = (entry.critical || 0) + (entry.high || 0) +
                  (entry.medium || 0) + (entry.low || 0) + (entry.info || 0);
      values.push(total);
    }

    // Destroy previous instance if re-rendering
    if (trendChartInstance) {
      trendChartInstance.destroy();
      trendChartInstance = null;
    }

    var ctx = canvas.getContext('2d');
    trendChartInstance = new Chart(ctx, {
      type: 'line',
      data: {
        labels: labels,
        datasets: [{
          label: 'Tickets',
          data: values,
          borderColor: colors.accent || '#63b3ed',
          backgroundColor: function () {
            try {
              var gradient = ctx.createLinearGradient(0, 0, 0, canvas.height);
              gradient.addColorStop(0, 'rgba(99, 179, 237, 0.25)');
              gradient.addColorStop(1, 'rgba(99, 179, 237, 0.02)');
              return gradient;
            } catch (e) {
              return 'rgba(99, 179, 237, 0.1)';
            }
          }(),
          fill: true,
          tension: 0.35,
          pointRadius: 4,
          pointBackgroundColor: colors.accent || '#63b3ed',
          pointBorderColor: colors.bg || '#0a0e14',
          pointBorderWidth: 2,
          borderWidth: 2,
        }],
      },
      options: {
        plugins: {
          legend: { display: false },
        },
        scales: {
          x: {
            grid: {
              color: colors.gridLine || 'rgba(125, 138, 154, 0.1)',
              drawBorder: false,
            },
            ticks: {
              color: colors.textMuted || '#7d8a9a',
            },
          },
          y: {
            beginAtZero: true,
            grid: {
              color: colors.gridLine || 'rgba(125, 138, 154, 0.1)',
              drawBorder: false,
            },
            ticks: {
              color: colors.textMuted || '#7d8a9a',
              precision: 0,
            },
          },
        },
      },
    });
  }

  /**
   * Render a doughnut chart showing verdict distribution.
   */
  function renderVerdictChart(legitimacy) {
    var canvas = document.getElementById('chart-verdicts');
    if (!canvas || typeof Chart === 'undefined') return;
    if (!legitimacy) return;

    var colors = (typeof EVAA_CHART_COLORS !== 'undefined') ? EVAA_CHART_COLORS : {};

    var data = [
      legitimacy.real_threat_count || 0,
      legitimacy.false_positive_count || 0,
      legitimacy.unclear_count || 0,
    ];
    var labelsList = ['True Positive', 'False Positive', 'Needs Investigation'];
    var bgColors = [
      colors.critical || '#ff3b57',
      colors.low || '#6bcf7f',
      colors.medium || '#d4a800',
    ];

    // Skip rendering if all zeroes
    var sum = data[0] + data[1] + data[2];
    if (sum === 0) return;

    // Destroy previous instance if re-rendering
    if (verdictChartInstance) {
      verdictChartInstance.destroy();
      verdictChartInstance = null;
    }

    var ctx = canvas.getContext('2d');
    verdictChartInstance = new Chart(ctx, {
      type: 'doughnut',
      data: {
        labels: labelsList,
        datasets: [{
          data: data,
          backgroundColor: bgColors,
          borderColor: colors.bg || '#0a0e14',
          borderWidth: 3,
        }],
      },
      options: {
        cutout: '65%',
        plugins: {
          legend: {
            position: 'bottom',
            labels: {
              color: colors.text || '#e8edf3',
              padding: 16,
              usePointStyle: true,
            },
          },
        },
      },
    });
  }

  // ---------------------------------------------------------------------------
  // Init
  // ---------------------------------------------------------------------------

  /**
   * Main initialization: load KPIs, fetch trend data, render charts.
   */
  async function init() {
    // 1. Load KPIs and narrative
    var kpiResult = await loadKPIs();

    // 2. Fetch trend data
    var trendData = await fetchJSON('/api/dashboard/trend?days=7');

    // 3. Try rendering charts; if Chart.js not yet loaded, retry after 100ms
    function tryRenderCharts() {
      if (typeof Chart === 'undefined') {
        setTimeout(tryRenderCharts, 100);
        return;
      }
      renderTrendChart(trendData);
      if (kpiResult && kpiResult.legitimacy) {
        renderVerdictChart(kpiResult.legitimacy);
      }
    }

    tryRenderCharts();
  }

  // ---------------------------------------------------------------------------
  // Entry point
  // ---------------------------------------------------------------------------

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
