/**
 * EVAA Campaigns Page - Campaign list and D3.js force-directed graph.
 * Fetches from /api/dashboard/threat-pulse and /api/dashboard/campaign-graph.
 */

class CampaignsPage {
  constructor() {
    this.init();
  }

  async init() {
    await Promise.allSettled([
      this.loadCampaignList(),
      this.loadCampaignGraph(),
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

  _setPlaceholder(container, message, className) {
    while (container.firstChild) container.removeChild(container.firstChild);
    const el = document.createElement(className === 'graph-placeholder' ? 'div' : 'li');
    el.className = className || 'empty-state';
    el.textContent = message;
    container.appendChild(el);
  }

  async loadCampaignList() {
    const data = await this.fetchJSON('/api/dashboard/threat-pulse');
    const container = document.getElementById('campaign-list');
    if (!container) return;

    if (!data || !data.campaigns || data.campaigns.length === 0) {
      this._setPlaceholder(container, 'No active campaigns detected.', 'empty-state');
      return;
    }

    while (container.firstChild) container.removeChild(container.firstChild);
    data.campaigns.forEach(campaign => {
      const li = document.createElement('li');
      li.className = 'campaign-item';

      const info = document.createElement('div');
      const name = document.createElement('div');
      name.className = 'campaign-name';
      name.textContent = campaign.name || campaign.campaign_id || 'Unknown Campaign';
      const meta = document.createElement('div');
      meta.className = 'campaign-meta';
      const ticketCount = campaign.ticket_count || (campaign.tickets ? campaign.tickets.length : 0);
      const iocCount = campaign.ioc_count || (campaign.iocs ? campaign.iocs.length : 0);
      meta.textContent = `${ticketCount} tickets` + (iocCount ? ` \u00B7 ${iocCount} IOCs` : '');
      info.appendChild(name);
      info.appendChild(meta);

      const badge = document.createElement('span');
      badge.className = 'campaign-badge';
      const sev = (campaign.severity || 'active').toLowerCase();
      badge.textContent = sev.charAt(0).toUpperCase() + sev.slice(1);
      // Color-code severity badges
      if (sev === 'critical') {
        badge.style.background = 'rgba(239,68,68,0.15)';
        badge.style.color = '#fca5a5';
      } else if (sev === 'high') {
        badge.style.background = 'rgba(249,115,22,0.15)';
        badge.style.color = '#fdba74';
      }

      li.appendChild(info);
      li.appendChild(badge);
      container.appendChild(li);
    });
  }

  async loadCampaignGraph() {
    const data = await this.fetchJSON('/api/dashboard/campaign-graph');
    const container = document.getElementById('campaign-graph');
    if (!container) return;

    // API returns "edges" not "links"
    const links = (data.links || data.edges || []).map(d => ({...d}));
    const nodes = (data.nodes || []).map(d => ({...d}));

    if (nodes.length === 0 && links.length === 0) {
      this._setPlaceholder(container, 'No campaign relationships to display.', 'graph-placeholder');
      return;
    }

    while (container.firstChild) container.removeChild(container.firstChild);

    const width = container.clientWidth;
    const height = container.clientHeight || 500;

    const svg = d3.select(container)
      .append('svg')
      .attr('width', width)
      .attr('height', height);

    // Main group that receives zoom/pan transforms
    const g = svg.append('g');

    // Enable zoom + pan
    const zoom = d3.zoom()
      .scaleExtent([0.2, 5])
      .on('zoom', (event) => {
        g.attr('transform', event.transform);
      });
    svg.call(zoom);

    // Double-click to reset view
    svg.on('dblclick.zoom', () => {
      svg.transition().duration(500).call(zoom.transform, d3.zoomIdentity);
    });

    const colorMap = {
      'campaign': '#6366f1',
      'ioc': '#ef4444',
      'ticket': '#3b82f6',
      'mitre': '#f59e0b',
    };

    const sizeMap = {
      'campaign': 14,
      'mitre': 10,
      'ticket': 7,
      'ioc': 6,
    };

    const simulation = d3.forceSimulation(nodes)
      .force('link', d3.forceLink(links).id(d => d.id).distance(60))
      .force('charge', d3.forceManyBody().strength(-150))
      .force('center', d3.forceCenter(width / 2, height / 2))
      .force('collision', d3.forceCollide().radius(d => (sizeMap[d.type] || 7) + 4));

    const link = g.append('g')
      .attr('class', 'links')
      .selectAll('line')
      .data(links)
      .join('line')
      .attr('stroke', 'rgba(255,255,255,0.12)')
      .attr('stroke-width', 1);

    const node = g.append('g')
      .attr('class', 'nodes')
      .selectAll('circle')
      .data(nodes)
      .join('circle')
      .attr('r', d => sizeMap[d.type] || 7)
      .attr('fill', d => colorMap[d.type] || '#6b7280')
      .attr('stroke', 'rgba(255,255,255,0.15)')
      .attr('stroke-width', 0.5)
      .style('cursor', 'grab')
      .call(d3.drag()
        .on('start', (event, d) => {
          if (!event.active) simulation.alphaTarget(0.3).restart();
          d.fx = d.x; d.fy = d.y;
        })
        .on('drag', (event, d) => { d.fx = event.x; d.fy = event.y; })
        .on('end', (event, d) => {
          if (!event.active) simulation.alphaTarget(0);
          d.fx = null; d.fy = null;
        })
      );

    // Labels (only for non-ticket nodes to reduce clutter)
    const label = g.append('g')
      .attr('class', 'labels')
      .selectAll('text')
      .data(nodes.filter(d => d.type !== 'ticket' || nodes.length < 30))
      .join('text')
      .text(d => d.label || d.id)
      .attr('font-size', d => d.type === 'mitre' ? '9px' : '8px')
      .attr('fill', '#a0a0b0')
      .attr('dx', d => (sizeMap[d.type] || 7) + 4)
      .attr('dy', 3)
      .style('pointer-events', 'none');

    // Tooltip on hover
    node.append('title').text(d => `${d.type}: ${d.label || d.id}`);

    // Highlight on hover
    node.on('mouseenter', function(event, d) {
      d3.select(this).attr('stroke', '#fff').attr('stroke-width', 2);
    }).on('mouseleave', function(event, d) {
      d3.select(this).attr('stroke', 'rgba(255,255,255,0.15)').attr('stroke-width', 0.5);
    });

    simulation.on('tick', () => {
      link
        .attr('x1', d => d.source.x).attr('y1', d => d.source.y)
        .attr('x2', d => d.target.x).attr('y2', d => d.target.y);
      node.attr('cx', d => d.x).attr('cy', d => d.y);
      label.attr('x', d => d.x).attr('y', d => d.y);
    });

    // Add legend
    this._addGraphLegend(container, colorMap);

    // Add zoom hint
    const hint = document.createElement('div');
    hint.className = 'graph-hint';
    hint.textContent = 'Scroll to zoom \u00B7 Drag to pan \u00B7 Double-click to reset';
    container.appendChild(hint);
  }

  _addGraphLegend(container, colorMap) {
    const legend = document.createElement('div');
    legend.className = 'graph-legend';
    const items = [
      { type: 'ticket', label: 'Ticket' },
      { type: 'mitre', label: 'MITRE' },
      { type: 'ioc', label: 'IOC' },
    ];
    items.forEach(item => {
      const el = document.createElement('span');
      el.className = 'graph-legend-item';
      const dot = document.createElement('span');
      dot.className = 'graph-legend-dot';
      dot.style.background = colorMap[item.type];
      const txt = document.createElement('span');
      txt.textContent = item.label;
      el.appendChild(dot);
      el.appendChild(txt);
      legend.appendChild(el);
    });
    container.appendChild(legend);
  }
}

document.addEventListener('DOMContentLoaded', () => {
  window.campaignsPage = new CampaignsPage();
});
