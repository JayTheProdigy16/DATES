/**
 * EVAA Chart.js Configuration - Shared dark theme for all charts.
 */
var EVAA_CHART_COLORS = {
  critical: '#ff3b57',
  high: '#ff8c42',
  medium: '#d4a800',
  low: '#6bcf7f',
  info: '#63b3ed',
  accent: '#63b3ed',
  bg: '#0a0e14',
  bgSecondary: '#131920',
  bgElevated: '#1a2332',
  text: '#e8edf3',
  textMuted: '#7d8a9a',
  border: '#1e2a3a',
  gridLine: 'rgba(125, 138, 154, 0.1)',
};

if (typeof Chart !== 'undefined') {
  Chart.defaults.color = EVAA_CHART_COLORS.textMuted;
  Chart.defaults.borderColor = EVAA_CHART_COLORS.gridLine;
  Chart.defaults.font.family = "'DM Sans', sans-serif";
  Chart.defaults.font.size = 12;
  Chart.defaults.plugins.legend.labels.usePointStyle = true;
  Chart.defaults.plugins.legend.labels.pointStyleWidth = 8;
  Chart.defaults.plugins.tooltip.backgroundColor = EVAA_CHART_COLORS.bgElevated;
  Chart.defaults.plugins.tooltip.titleColor = EVAA_CHART_COLORS.text;
  Chart.defaults.plugins.tooltip.bodyColor = EVAA_CHART_COLORS.text;
  Chart.defaults.plugins.tooltip.borderColor = EVAA_CHART_COLORS.border;
  Chart.defaults.plugins.tooltip.borderWidth = 1;
  Chart.defaults.plugins.tooltip.padding = 12;
  Chart.defaults.plugins.tooltip.cornerRadius = 8;
  Chart.defaults.responsive = true;
  Chart.defaults.maintainAspectRatio = false;
}
