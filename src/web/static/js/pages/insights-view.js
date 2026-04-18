/**
 * EVAA Analytics V2 - Chart.js powered analytics dashboard.
 * Fetches from /api/ai-analytics/* endpoints.
 */

class AnalyticsV2 {
  constructor() {
    this.charts = {};
    this.init();
  }

  async init() {
    await Promise.allSettled([
      this.loadPerformanceMetrics(),
      this.loadConfidenceDistribution(),
      this.loadVerdictBreakdown(),
      this.loadActionsSummary(),
    ]);
  }

  async fetchJSON(url) {
    try {
      const res = await fetch(url);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return await res.json();
    } catch (err) {
      console.error(`Failed to fetch ${url}:`, err);
      return null;
    }
  }

  _setPlaceholder(container, message) {
    while (container.firstChild) container.removeChild(container.firstChild);
    const div = document.createElement('div');
    div.className = 'loading-placeholder';
    div.textContent = message;
    container.appendChild(div);
  }

  async loadPerformanceMetrics() {
    const data = await this.fetchJSON('/api/ai-analytics/performance');
    const container = document.getElementById('performance-metrics');
    if (!container) return;

    if (!data) {
      this._setPlaceholder(container, 'Failed to load metrics');
      return;
    }

    const metrics = [
      { label: 'Total Analyzed', value: data.total_analyzed ?? 0 },
      { label: 'Avg Confidence', value: `${(data.average_confidence ?? 0).toFixed(1)}%` },
      { label: 'Accepted', value: data.feedback_stats?.accepted ?? 0 },
      { label: 'Rejected', value: data.feedback_stats?.rejected ?? 0 },
      { label: 'Agreement Rate', value: data.agreement_rate != null ? `${(data.agreement_rate * 100).toFixed(0)}%` : 'N/A' },
    ];

    while (container.firstChild) container.removeChild(container.firstChild);
    metrics.forEach(m => {
      const card = document.createElement('div');
      card.className = 'metric-card';
      const val = document.createElement('div');
      val.className = 'metric-value';
      val.textContent = m.value;
      const lbl = document.createElement('div');
      lbl.className = 'metric-label';
      lbl.textContent = m.label;
      card.appendChild(val);
      card.appendChild(lbl);
      container.appendChild(card);
    });
  }

  async loadConfidenceDistribution() {
    const data = await this.fetchJSON('/api/ai-analytics/confidence-distribution');
    const canvas = document.getElementById('confidence-chart');
    if (!canvas || !data) return;

    // API returns { histogram: { "0-9": N, "10-19": N, ... } }
    const histogram = data.histogram || {};
    const labels = Object.keys(histogram);
    const values = Object.values(histogram);

    this.charts.confidence = new Chart(canvas.getContext('2d'), {
      type: 'bar',
      data: {
        labels,
        datasets: [{
          label: 'Tickets',
          data: values,
          backgroundColor: 'rgba(99, 102, 241, 0.7)',
          borderColor: 'rgba(99, 102, 241, 1)',
          borderWidth: 1,
          borderRadius: 4,
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: {
            ticks: { color: '#a0a0b0' },
            grid: { color: 'rgba(255,255,255,0.05)' },
            title: { display: true, text: 'Confidence Range', color: '#a0a0b0' }
          },
          y: {
            ticks: { color: '#a0a0b0', stepSize: 1 },
            grid: { color: 'rgba(255,255,255,0.05)' },
            title: { display: true, text: 'Count', color: '#a0a0b0' }
          }
        }
      }
    });
  }

  async loadVerdictBreakdown() {
    const data = await this.fetchJSON('/api/ai-analytics/threat-legitimacy');
    const canvas = document.getElementById('verdict-chart');
    if (!canvas || !data) return;

    // API returns flat fields: real_threat_count, false_positive_count, unclear_count
    const verdicts = {
      'Real Threat': data.real_threat_count || 0,
      'False Positive': data.false_positive_count || 0,
      'Unclear': data.unclear_count || 0,
    };

    // Skip rendering if all zeros
    const total = Object.values(verdicts).reduce((a, b) => a + b, 0);
    if (total === 0) {
      const parent = canvas.parentElement;
      if (parent) this._setPlaceholder(parent, 'No verdict data yet');
      return;
    }

    const labels = Object.keys(verdicts);
    const values = Object.values(verdicts);
    const bgColors = ['#ef4444', '#22c55e', '#6b7280'];

    this.charts.verdict = new Chart(canvas.getContext('2d'), {
      type: 'doughnut',
      data: {
        labels,
        datasets: [{
          data: values,
          backgroundColor: bgColors,
          borderWidth: 0,
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: {
            position: 'bottom',
            labels: { color: '#a0a0b0', padding: 16 }
          }
        }
      }
    });
  }

  async loadActionsSummary() {
    const data = await this.fetchJSON('/api/ai-analytics/actions-summary');
    const canvas = document.getElementById('actions-chart');
    if (!canvas || !data) return;

    // API returns { most_common_actions: [{action, count}, ...], immediate_actions: [...], ... }
    const actions = data.most_common_actions || [];

    if (actions.length === 0) {
      const parent = canvas.parentElement;
      if (parent) this._setPlaceholder(parent, 'No action data yet');
      return;
    }

    const labels = actions.map(a => a.action || a.name || 'Unknown');
    const values = actions.map(a => a.count || 0);

    this.charts.actions = new Chart(canvas.getContext('2d'), {
      type: 'bar',
      data: {
        labels,
        datasets: [{
          label: 'Frequency',
          data: values,
          backgroundColor: 'rgba(34, 197, 94, 0.7)',
          borderColor: 'rgba(34, 197, 94, 1)',
          borderWidth: 1,
          borderRadius: 4,
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        indexAxis: 'y',
        plugins: { legend: { display: false } },
        scales: {
          x: {
            ticks: { color: '#a0a0b0', stepSize: 1 },
            grid: { color: 'rgba(255,255,255,0.05)' }
          },
          y: {
            ticks: { color: '#a0a0b0' },
            grid: { display: false }
          }
        }
      }
    });
  }
}

document.addEventListener('DOMContentLoaded', () => {
  window.analyticsV2 = new AnalyticsV2();
});
