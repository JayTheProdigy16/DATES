/**
 * EVAA Dashboard Insight Charts
 * Renders Chart.js charts for trend, threat types, and SLA gauge.
 * Also renders the device risk heatmap (CSS grid).
 */

class DashboardCharts {
  constructor() {
    this.trendChart = null;
    this.threatChart = null;
    this.slaChart = null;
    this.init();
  }

  init() {
    this.loadTrend(7);
    this.loadThreatTypes();
    this.loadSLA();
    this.loadDeviceRisk();
    this.setupToggle();
  }

  setupToggle() {
    document.querySelectorAll('.insight-toggle-btn').forEach(btn => {
      btn.addEventListener('click', (e) => {
        var parent = e.target.closest('.insight-toggle');
        parent.querySelectorAll('.insight-toggle-btn').forEach(b => {
          b.classList.remove('active');
          b.setAttribute('aria-checked', 'false');
        });
        e.target.classList.add('active');
        e.target.setAttribute('aria-checked', 'true');
        var days = parseInt(e.target.dataset.days, 10);
        this.loadTrend(days);
      });
    });
  }

  async loadTrend(days) {
    try {
      this._setLoading('chart-trend', true);
      var resp = await fetch('/api/dashboard/trend?days=' + days);
      if (!resp.ok) { this._setLoading('chart-trend', false); return; }
      var data = await resp.json();
      this.renderTrendChart(data.trend || []);
      this._setLoading('chart-trend', false);
    } catch (err) {
      this._setLoading('chart-trend', false);
    }
  }

  renderTrendChart(trend) {
    var canvas = document.getElementById('chart-trend');
    if (!canvas || typeof Chart === 'undefined') return;

    if (this.trendChart) { try { this.trendChart.destroy(); } catch (_) { /* chart already destroyed */ } }

    var labels = trend.map(function(d) { return d.date; });
    var critical = trend.map(function(d) { return d.critical || 0; });
    var high = trend.map(function(d) { return d.high || 0; });
    var medium = trend.map(function(d) { return d.medium || 0; });
    var low = trend.map(function(d) { return d.low || 0; });

    this.trendChart = new Chart(canvas, {
      type: 'line',
      data: {
        labels: labels,
        datasets: [
          { label: 'Critical', data: critical, borderColor: EVAA_CHART_COLORS.critical, backgroundColor: 'transparent', tension: 0.3, pointRadius: 3 },
          { label: 'High', data: high, borderColor: EVAA_CHART_COLORS.high, backgroundColor: 'transparent', tension: 0.3, pointRadius: 3 },
          { label: 'Medium', data: medium, borderColor: EVAA_CHART_COLORS.medium, backgroundColor: 'transparent', tension: 0.3, pointRadius: 3 },
          { label: 'Low', data: low, borderColor: EVAA_CHART_COLORS.low, backgroundColor: 'transparent', tension: 0.3, pointRadius: 3 },
        ],
      },
      options: {
        scales: {
          y: { beginAtZero: true, ticks: { stepSize: 1 }, grid: { color: EVAA_CHART_COLORS.gridLine } },
          x: { grid: { display: false } },
        },
        plugins: { legend: { position: 'bottom' } },
      },
    });
  }

  async loadThreatTypes() {
    try {
      this._setLoading('chart-threats', true);
      var resp = await fetch('/api/dashboard/threat-feed?limit=50');
      if (!resp.ok) { this._setLoading('chart-threats', false); return; }
      var data = await resp.json();
      var threats = data.events || [];
      this.renderThreatChart(threats);
      this._setLoading('chart-threats', false);
    } catch (err) {
      this._setLoading('chart-threats', false);
    }
  }

  renderThreatChart(threats) {
    var canvas = document.getElementById('chart-threats');
    if (!canvas || typeof Chart === 'undefined') return;

    if (this.threatChart) { try { this.threatChart.destroy(); } catch (_) { /* chart already destroyed */ } }

    var counts = {};
    threats.forEach(function(t) {
      var type = t.threat_type || t.severity || t.risk_level || 'Unknown';
      type = type.charAt(0).toUpperCase() + type.slice(1).toLowerCase();
      counts[type] = (counts[type] || 0) + 1;
    });

    var sorted = Object.entries(counts).sort(function(a, b) { return b[1] - a[1]; }).slice(0, 6);
    var labels = sorted.map(function(s) { return s[0]; });
    var values = sorted.map(function(s) { return s[1]; });

    var colors = [
      EVAA_CHART_COLORS.critical,
      EVAA_CHART_COLORS.high,
      EVAA_CHART_COLORS.medium,
      EVAA_CHART_COLORS.accent,
      EVAA_CHART_COLORS.low,
      EVAA_CHART_COLORS.info,
    ];

    this.threatChart = new Chart(canvas, {
      type: 'bar',
      data: {
        labels: labels,
        datasets: [{
          data: values,
          backgroundColor: colors.slice(0, labels.length),
          borderRadius: 4,
          barThickness: 20,
        }],
      },
      options: {
        indexAxis: 'y',
        scales: {
          x: { beginAtZero: true, ticks: { stepSize: 1 }, grid: { color: EVAA_CHART_COLORS.gridLine } },
          y: { grid: { display: false } },
        },
        plugins: { legend: { display: false } },
      },
    });
  }

  async loadSLA() {
    try {
      this._setLoading('chart-sla', true);
      var resp = await fetch('/api/dashboard/quick-stats');
      if (!resp.ok) { this._setLoading('chart-sla', false); return; }
      var data = await resp.json();
      var slaRisk = (data.sla_risk && data.sla_risk.value) || 0;
      var totalTickets = (data.total_tickets && data.total_tickets.value) || 0;
      var pct;
      if (totalTickets <= 0) {
        pct = 100;
      } else {
        pct = Math.round(Math.max(0, ((totalTickets - slaRisk) / totalTickets) * 100));
      }
      this.renderSLAGauge(pct);
      this._setLoading('chart-sla', false);
    } catch (err) {
      this._setLoading('chart-sla', false);
    }
  }

  renderSLAGauge(pct) {
    var canvas = document.getElementById('chart-sla');
    if (!canvas || typeof Chart === 'undefined') return;

    if (this.slaChart) { try { this.slaChart.destroy(); } catch (_) { /* chart already destroyed */ } }

    var color;
    if (pct >= 95) {
      color = EVAA_CHART_COLORS.low;
    } else if (pct >= 80) {
      color = EVAA_CHART_COLORS.medium;
    } else {
      color = EVAA_CHART_COLORS.critical;
    }

    this.slaChart = new Chart(canvas, {
      type: 'doughnut',
      data: {
        datasets: [{
          data: [pct, 100 - pct],
          backgroundColor: [color, EVAA_CHART_COLORS.bgElevated],
          borderWidth: 0,
        }],
      },
      options: {
        circumference: 180,
        rotation: -90,
        cutout: '75%',
        plugins: { legend: { display: false }, tooltip: { enabled: false } },
      },
    });

    var label = document.getElementById('sla-label');
    if (label) {
      label.textContent = pct + '%';
      label.style.color = color;
    }
  }

  async loadDeviceRisk() {
    var grid = document.getElementById('device-risk-grid');
    if (!grid) return;

    try {
      var resp = await fetch('/api/dashboard/device-risk-map');
      if (!resp.ok) return;
      var data = await resp.json();
      var devices = (data.devices || []).slice(0, 6);

      if (devices.length === 0) {
        grid.textContent = '';
        var empty = document.createElement('div');
        empty.className = 'insight-empty';
        empty.textContent = 'No device data available';
        grid.appendChild(empty);
        return;
      }

      grid.textContent = '';
      devices.forEach(function(dev) {
        var score = dev.risk_score || 0;
        var level;
        if (score >= 60) {
          level = 'critical';
        } else if (score >= 40) {
          level = 'high';
        } else if (score >= 20) {
          level = 'medium';
        } else {
          level = 'low';
        }

        var card = document.createElement('div');
        card.className = 'device-risk-card device-risk-card--' + level;

        var hostname = document.createElement('div');
        hostname.className = 'device-risk-hostname';
        hostname.textContent = dev.hostname || 'Unknown';
        card.appendChild(hostname);

        var meta = document.createElement('div');
        meta.className = 'device-risk-meta';
        meta.textContent = (dev.os || 'Unknown OS') + ' | ' + (dev.ticket_count || 0) + ' tickets';
        card.appendChild(meta);

        grid.appendChild(card);
      });
    } catch (err) {
      if (grid) {
        grid.textContent = '';
        var errDiv = document.createElement('div');
        errDiv.className = 'insight-empty';
        errDiv.textContent = 'Failed to load devices';
        grid.appendChild(errDiv);
      }
    }
  }

  _setLoading(canvasId, loading) {
    var canvas = document.getElementById(canvasId);
    if (!canvas) return;
    var container = canvas.closest('.insight-chart');
    if (!container) return;
    if (loading) {
      container.classList.add('insight-chart--loading');
    } else {
      container.classList.remove('insight-chart--loading');
    }
  }

  async refreshAll() {
    var activeBtn = document.querySelector('.insight-toggle-btn.active');
    var days = activeBtn ? parseInt(activeBtn.dataset.days, 10) : 7;
    await Promise.all([
      this.loadTrend(days),
      this.loadThreatTypes(),
      this.loadSLA(),
      this.loadDeviceRisk(),
    ]);
  }
}

document.addEventListener('DOMContentLoaded', function() {
  var waitForChart = setInterval(function() {
    if (typeof Chart !== 'undefined' && typeof EVAA_CHART_COLORS !== 'undefined') {
      clearInterval(waitForChart);
      window.dashboardCharts = new DashboardCharts();
    }
  }, 100);
  setTimeout(function() { clearInterval(waitForChart); }, 5000);
});
