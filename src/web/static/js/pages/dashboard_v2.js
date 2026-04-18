/**
 * EVAA Dashboard V2 - Verdict-Driven Security Operations
 * CSS-only charts, AJAX filtering with verdict support, and ROI metrics.
 *
 * Security: All dynamic values use textContent (never innerHTML).
 * Data originates from authenticated /api/tickets endpoint.
 */

class DashboardV2 {
  constructor() {
    this.tickets = [];
    this.filters = {
      severity: 'all',
      status: 'all',
      verdict: 'all',
      search: ''
    };
    this.pagination = { limit: 50, offset: 0, total: 0 };
    this.analyzing = new Set();
    this.ajaxActive = false;
    this.fetchController = null;
    this.activeAnimations = new Map();
    this.searchTimeout = null;
    this.ticketObserver = null;
    this.prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    this.autoRefreshCountdown = null;
    this.autoRefreshSeconds = 30;
    this.init();
  }

  init() {
    this.setupEventListeners();
    this.setupAnimations();
    this.renderDonutChart();
    this.animateStatCards();
    this.animateBarCharts();
    this.startAutoRefresh();
    this.setupVisibilityHandler();
    this.loadAnomalyAlerts();
    this.loadCostWidget();
    this.loadDeviceRisk();
  }

  // ---- Event Listeners ------------------------------------------------

  setupEventListeners() {
    // Filter chips (severity, status, verdict)
    document.querySelectorAll('.filter-chip').forEach(chip => {
      chip.addEventListener('click', (e) => {
        const parent = e.target.parentElement;
        parent.querySelectorAll('.filter-chip').forEach(c => {
          c.classList.remove('active');
          c.setAttribute('aria-checked', 'false');
        });
        e.target.classList.add('active');
        e.target.setAttribute('aria-checked', 'true');
        this.updateFilters();
        this.pagination.offset = 0;
        this.fetchTickets();
      });
    });

    // Search input (debounced)
    const searchInput = document.getElementById('ticket-search');
    if (searchInput) {
      searchInput.addEventListener('input', (e) => {
        clearTimeout(this.searchTimeout);
        this.searchTimeout = setTimeout(() => {
          this.filters.search = e.target.value.trim();
          this.pagination.offset = 0;
          this.fetchTickets();
        }, 300);
      });
    }

    // Refresh button
    const refreshBtn = document.getElementById('btn-refresh');
    if (refreshBtn) {
      refreshBtn.addEventListener('click', () => this.refreshData());
    }

    // Batch analyze button
    const batchBtn = document.getElementById('btn-batch-analyze');
    if (batchBtn) {
      batchBtn.addEventListener('click', () => this.batchAnalyze(batchBtn));
    }

    this.setupSidebarToggle();
    this.setupKeyboardShortcuts();
  }

  setupSidebarToggle() {
    const sidebar = document.getElementById('sidebar');
    const toggleBtn = document.getElementById('sidebar-toggle');
    const backdrop = document.getElementById('sidebar-backdrop');

    if (!sidebar || !toggleBtn) return;

    toggleBtn.addEventListener('click', () => {
      const isOpen = sidebar.classList.toggle('open');
      toggleBtn.setAttribute('aria-expanded', String(isOpen));
      if (backdrop) backdrop.classList.toggle('active', isOpen);
    });

    if (backdrop) {
      backdrop.addEventListener('click', () => {
        sidebar.classList.remove('open');
        toggleBtn.setAttribute('aria-expanded', 'false');
        backdrop.classList.remove('active');
      });
    }
  }

  setupKeyboardShortcuts() {
    document.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault();
        document.getElementById('ticket-search')?.focus();
      }
      if ((e.metaKey || e.ctrlKey) && e.key === 'r') {
        e.preventDefault();
        document.getElementById('btn-refresh')?.click();
      }
      if (e.key === 'Escape') {
        const searchInput = document.getElementById('ticket-search');
        if (searchInput && searchInput === document.activeElement) {
          searchInput.value = '';
          searchInput.blur();
        }
      }
    });
  }

  setupAnimations() {
    if (this.prefersReducedMotion) {
      document.querySelectorAll('.animate-in').forEach(el => {
        el.style.opacity = '1';
        el.style.transform = 'none';
      });
      document.querySelectorAll('.ticket-item').forEach(el => {
        el.style.opacity = '1';
        el.style.transform = 'none';
      });
      return;
    }

    this.ticketObserver = new IntersectionObserver(
      (entries) => {
        entries.forEach(entry => {
          if (entry.isIntersecting) {
            entry.target.style.opacity = '1';
            entry.target.style.transform = 'translateY(0)';
            this.ticketObserver.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.1 }
    );
    document.querySelectorAll('.ticket-item').forEach(t => this.ticketObserver.observe(t));

    document.querySelectorAll('.stat-card').forEach(card => {
      card.addEventListener('mouseenter', () => {
        card.style.transform = 'translateY(-4px) scale(1.01)';
      });
      card.addEventListener('mouseleave', () => {
        card.style.transform = 'translateY(0) scale(1)';
      });
    });
  }

  // ---- CSS Donut Chart ------------------------------------------------

  renderDonutChart() {
    const container = document.querySelector('.donut-container');
    if (!container) return;

    const tp = parseInt(container.dataset.tp, 10) || 0;
    const fp = parseInt(container.dataset.fp, 10) || 0;
    const benign = parseInt(container.dataset.benign, 10) || 0;
    const needsInv = parseInt(container.dataset.needsInv, 10) || 0;
    const total = tp + fp + benign + needsInv;

    if (total === 0) {
      const ring = document.getElementById('donut-ring');
      if (ring) ring.style.background = 'var(--color-bg-elevated)';
      const center = document.querySelector('.donut-center-label');
      if (center) center.textContent = 'No data';
      return;
    }

    const ring = document.getElementById('donut-ring');
    if (!ring) return;

    // Calculate degrees for each segment
    const tpDeg = (tp / total) * 360;
    const fpDeg = (fp / total) * 360;
    const benignDeg = (benign / total) * 360;
    const needsInvDeg = (needsInv / total) * 360;

    // Build conic-gradient
    // Order: TP (red), FP (green), Benign (blue), Needs Inv (yellow)
    let offset = 0;
    const segments = [];

    if (tp > 0) {
      segments.push('var(--color-critical) ' + offset + 'deg ' + (offset + tpDeg) + 'deg');
      offset += tpDeg;
    }
    if (fp > 0) {
      segments.push('var(--color-low) ' + offset + 'deg ' + (offset + fpDeg) + 'deg');
      offset += fpDeg;
    }
    if (benign > 0) {
      segments.push('var(--color-info) ' + offset + 'deg ' + (offset + benignDeg) + 'deg');
      offset += benignDeg;
    }
    if (needsInv > 0) {
      segments.push('var(--color-medium) ' + offset + 'deg ' + (offset + needsInvDeg) + 'deg');
      offset += needsInvDeg;
    }

    if (segments.length > 0) {
      ring.style.background = 'conic-gradient(' + segments.join(', ') + ')';
    }
  }

  // ---- Stat Card Animations -------------------------------------------

  animateStatCards() {
    if (this.prefersReducedMotion) return;

    document.querySelectorAll('.stat-value').forEach(el => {
      const text = el.textContent.trim();
      const match = text.match(/^([\d.]+)([%s]?)$/);
      if (!match) return;

      if (this.activeAnimations.has(el)) {
        cancelAnimationFrame(this.activeAnimations.get(el));
        this.activeAnimations.delete(el);
      }

      const target = parseFloat(match[1]);
      const suffix = match[2];
      const isFloat = text.includes('.');
      const duration = 800;
      const startTime = performance.now();

      const animate = (currentTime) => {
        const elapsed = currentTime - startTime;
        const progress = Math.min(elapsed / duration, 1);
        const eased = 1 - Math.pow(1 - progress, 3);
        const current = target * eased;

        if (isFloat) {
          el.textContent = current.toFixed(1) + suffix;
        } else {
          el.textContent = Math.round(current) + suffix;
        }

        if (progress < 1) {
          const frameId = requestAnimationFrame(animate);
          this.activeAnimations.set(el, frameId);
        } else {
          el.textContent = text;
          this.activeAnimations.delete(el);
        }
      };

      const frameId = requestAnimationFrame(animate);
      this.activeAnimations.set(el, frameId);
    });
  }

  // ---- Bar Chart Animations -------------------------------------------

  animateBarCharts() {
    if (this.prefersReducedMotion) return;

    // Animate bar fills from 0 to target width on first paint
    const bars = document.querySelectorAll('.bar-fill--v2');
    bars.forEach(bar => {
      const targetWidth = bar.style.width;
      bar.style.width = '0%';
      // Stagger slightly
      requestAnimationFrame(() => {
        requestAnimationFrame(() => {
          bar.style.width = targetWidth;
        });
      });
    });
  }

  // ---- Filter State ---------------------------------------------------

  updateFilters() {
    const filterGroups = document.querySelectorAll('.filter-group');

    // Group 0: severity
    if (filterGroups[0]) {
      const active = filterGroups[0].querySelector('.filter-chip.active');
      if (active) {
        this.filters.severity = (active.dataset.value || active.textContent.trim().toLowerCase());
      }
    }

    // Group 1: status
    if (filterGroups[1]) {
      const active = filterGroups[1].querySelector('.filter-chip.active');
      if (active) {
        this.filters.status = (active.dataset.value || active.textContent.trim().toLowerCase());
      }
    }

    // Group 2: verdict
    if (filterGroups[2]) {
      const active = filterGroups[2].querySelector('.filter-chip.active');
      if (active) {
        this.filters.verdict = (active.dataset.value || active.textContent.trim().toLowerCase());
      }
    }
  }

  // ---- AJAX Ticket Fetching -------------------------------------------

  fetchTickets() {
    if (this.fetchController) {
      this.fetchController.abort();
    }
    this.fetchController = new AbortController();

    const activeCase = document.activeElement?.closest('.ticket-item')?.dataset?.case;

    this.showLoadingState();

    const params = new URLSearchParams();
    params.set('limit', this.pagination.limit);
    params.set('offset', this.pagination.offset);

    if (this.filters.severity && this.filters.severity !== 'all') {
      params.set('severity', this.filters.severity);
    }

    if (this.filters.status && this.filters.status !== 'all') {
      const statusMap = {
        'unassigned': 'unassigned',
        'in progress': 'in_progress',
        'in_progress': 'in_progress',
        'resolved': 'resolved'
      };
      const mapped = statusMap[this.filters.status] || this.filters.status;
      params.set('status', mapped);
    }

    if (this.filters.search) {
      params.set('search', this.filters.search);
    }

    if (this.filters.verdict && this.filters.verdict !== 'all') {
      params.set('verdict', this.filters.verdict);
    }

    return fetch('/api/tickets?' + params.toString(), {
      signal: this.fetchController.signal
    })
      .then(resp => {
        if (!resp.ok) {
          let message;
          switch (true) {
            case resp.status === 401 || resp.status === 403:
              message = 'Session expired. Please refresh the page.';
              break;
            case resp.status === 404:
              message = 'Tickets endpoint not found. Please contact support.';
              break;
            case resp.status === 429:
              message = 'Too many requests. Please wait a moment.';
              break;
            case resp.status >= 500:
              message = 'Server error. Please try again in a moment.';
              break;
            default:
              message = 'Failed to load tickets (error ' + resp.status + ')';
          }
          throw new Error(message);
        }
        return resp.json();
      })
      .then(data => {
        this.hideLoadingState();
        this.tickets = data.tickets || [];
        this.pagination.total = data.total || 0;
        this.ajaxActive = true;

        this.renderTicketList();
        this.updateTicketCount();

        if (activeCase) {
          const target = document.querySelector('.ticket-item[data-case="' + CSS.escape(activeCase) + '"]');
          if (target) target.focus();
        }
      })
      .catch(err => {
        if (err.name === 'AbortError') return;
        this.hideLoadingState();
        this.showNotificationWithRetry(
          err.message || 'Failed to load tickets',
          () => this.fetchTickets()
        );
      });
  }

  // ---- Rendering ------------------------------------------------------

  renderTicketList() {
    const list = document.querySelector('.ticket-list');
    if (!list) return;

    if (this.ticketObserver) {
      this.ticketObserver.disconnect();
    }

    if (this.tickets.length === 0) {
      this.hideLoadingState();
      list.textContent = '';
      const hasActiveFilter = this.filters.severity !== 'all'
                           || this.filters.status !== 'all'
                           || this.filters.verdict !== 'all'
                           || this.filters.search;

      const emptyDiv = document.createElement('div');
      emptyDiv.className = 'empty-state';

      const icon = document.createElement('div');
      icon.className = 'empty-state-icon';
      icon.setAttribute('aria-hidden', 'true');
      icon.textContent = hasActiveFilter ? '\u{1F50D}' : '\u{2705}';
      emptyDiv.appendChild(icon);

      const title = document.createElement('h3');
      title.className = 'empty-state-title';
      title.textContent = hasActiveFilter ? 'No tickets match your filters' : 'No tickets found';
      emptyDiv.appendChild(title);

      const msg = document.createElement('p');
      msg.className = 'empty-state-message';
      msg.textContent = hasActiveFilter
        ? 'Try adjusting your severity, status, verdict, or search filters.'
        : 'All caught up! No security tickets to review.';
      emptyDiv.appendChild(msg);

      if (hasActiveFilter) {
        const clearBtn = document.createElement('button');
        clearBtn.className = 'btn';
        clearBtn.textContent = 'Clear All Filters';
        clearBtn.addEventListener('click', () => {
          this.filters = { severity: 'all', status: 'all', verdict: 'all', search: '' };
          const searchInput = document.getElementById('ticket-search');
          if (searchInput) searchInput.value = '';
          document.querySelectorAll('.filter-group').forEach(group => {
            group.querySelectorAll('.filter-chip').forEach((chip, i) => {
              chip.classList.toggle('active', i === 0);
              chip.setAttribute('aria-checked', i === 0 ? 'true' : 'false');
            });
          });
          this.fetchTickets();
        });
        emptyDiv.appendChild(clearBtn);
      }

      list.appendChild(emptyDiv);
      return;
    }

    list.textContent = '';
    this.tickets.forEach(ticket => {
      const item = this._buildTicketElement(ticket);
      list.appendChild(item);
    });

    if (this.ticketObserver) {
      list.querySelectorAll('.ticket-item').forEach(t => this.ticketObserver.observe(t));
    }
  }

  _buildTicketElement(ticket) {
    const sev = (ticket.severity || 'info').toLowerCase();
    const caseNum = ticket.case_number || 'N/A';
    const analyzed = !!ticket._analyzed;
    const isAnalyzing = this.analyzing.has(ticket.case_number);
    const verdict = (ticket._verdict || '').toLowerCase();

    const a = document.createElement('a');
    a.href = '/ticket/' + encodeURIComponent(caseNum);
    a.className = 'ticket-item';
    a.dataset.case = caseNum;
    a.dataset.severity = sev;
    a.dataset.status = (ticket.status || 'open').toLowerCase();
    a.dataset.analyzed = analyzed ? 'true' : 'false';
    a.dataset.verdict = verdict;
    a.dataset.testid = 'ticket-item-' + caseNum;
    a.style.setProperty('--ticket-color', 'var(--color-' + sev + ')');

    // Severity badge
    const badge = document.createElement('div');
    badge.className = 'severity-badge severity-' + sev;
    badge.textContent = ticket.severity || 'Unknown';
    a.appendChild(badge);

    // Main content
    const main = document.createElement('div');
    main.className = 'ticket-main';

    const titleDiv = document.createElement('div');
    titleDiv.className = 'ticket-title';
    const idSpan = document.createElement('span');
    idSpan.className = 'ticket-id';
    idSpan.textContent = '#' + caseNum;
    const titleSpan = document.createElement('span');
    titleSpan.textContent = ticket.title || 'Untitled';
    titleDiv.appendChild(idSpan);
    titleDiv.appendChild(titleSpan);

    // Verdict badge
    const verdictBadge = this._createVerdictBadge(verdict, analyzed);
    if (verdictBadge) {
      titleDiv.appendChild(verdictBadge);
    }

    main.appendChild(titleDiv);

    const descDiv = document.createElement('div');
    descDiv.className = 'ticket-description';
    descDiv.textContent = this.truncate(ticket.description || ticket.details || '', 200);
    main.appendChild(descDiv);

    const metaDiv = document.createElement('div');
    metaDiv.className = 'ticket-meta';

    if (ticket._device) {
      const tag = document.createElement('span');
      tag.className = 'ticket-tag';
      tag.textContent = '\uD83D\uDDA5 ' + ticket._device;
      metaDiv.appendChild(tag);
    }
    if (ticket._ioc_count) {
      const tag = document.createElement('span');
      tag.className = 'ticket-tag';
      tag.textContent = '\uD83D\uDD0D ' + ticket._ioc_count + ' IOC' + (ticket._ioc_count !== 1 ? 's' : '');
      metaDiv.appendChild(tag);
    }
    if (ticket._mitre_first) {
      const tag = document.createElement('span');
      tag.className = 'ticket-tag';
      tag.textContent = '\uD83C\uDFAF ' + ticket._mitre_first;
      metaDiv.appendChild(tag);
    }
    if (!analyzed && !isAnalyzing) {
      const tag = document.createElement('span');
      tag.className = 'ticket-tag ticket-tag--warning';
      tag.textContent = '\u26A0 Not analyzed';
      metaDiv.appendChild(tag);
    }
    if (isAnalyzing) {
      const tag = document.createElement('span');
      tag.className = 'ticket-tag';
      tag.style.color = 'var(--color-accent)';
      tag.textContent = '\u27F3 Analyzing...';
      metaDiv.appendChild(tag);
    }
    main.appendChild(metaDiv);
    a.appendChild(main);

    // Actions
    const actionsDiv = document.createElement('div');
    actionsDiv.className = 'ticket-actions';
    const btn = document.createElement('button');

    if (isAnalyzing) {
      btn.className = 'btn btn-analyze analyzing';
      btn.disabled = true;
      const icon = document.createElement('span');
      icon.className = 'analyze-icon';
      icon.style.display = 'inline-block';
      if (!this.prefersReducedMotion) {
        icon.style.animation = 'spin 1s linear infinite';
      }
      icon.textContent = '\u27F3';
      const text = document.createElement('span');
      text.className = 'analyze-text';
      text.textContent = 'Analyzing...';
      btn.appendChild(icon);
      btn.appendChild(text);
    } else if (analyzed) {
      btn.className = 'btn btn-reanalyze';
      btn.title = 'Re-run AI Analysis';
      const icon = document.createElement('span');
      icon.className = 'analyze-icon';
      icon.textContent = '\u27F3';
      const text = document.createElement('span');
      text.className = 'analyze-text';
      text.textContent = 'Re-analyze';
      btn.appendChild(icon);
      btn.appendChild(text);
    } else {
      btn.className = 'btn btn-analyze';
      btn.title = 'Run AI Analysis';
      const icon = document.createElement('span');
      icon.className = 'analyze-icon';
      icon.textContent = '\u25B6';
      const text = document.createElement('span');
      text.className = 'analyze-text';
      text.textContent = 'Analyze';
      btn.appendChild(icon);
      btn.appendChild(text);
    }

    const caseCopy = caseNum;
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      e.preventDefault();
      window.dashboardV2.analyzeTicket(caseCopy, btn);
    });
    actionsDiv.appendChild(btn);
    a.appendChild(actionsDiv);

    // Time
    const timeDiv = document.createElement('div');
    timeDiv.className = 'ticket-time';
    const timeVal = document.createElement('span');
    timeVal.className = 'ticket-time-value';
    timeVal.textContent = ticket.created_at || ticket.created || '';
    const timeLbl = document.createElement('span');
    timeLbl.className = 'ticket-time-label';
    timeLbl.textContent = 'Created';
    timeDiv.appendChild(timeVal);
    timeDiv.appendChild(timeLbl);
    a.appendChild(timeDiv);

    return a;
  }

  _createVerdictBadge(verdict, analyzed) {
    if (!verdict && !analyzed) return null;

    const span = document.createElement('span');
    span.dataset.testid = 'verdict-badge';

    const map = {
      'true_positive':      { cls: 'verdict-badge--tp',        label: 'TP' },
      'false_positive':     { cls: 'verdict-badge--fp',        label: 'FP' },
      'benign_activity':    { cls: 'verdict-badge--benign',    label: 'BENIGN' },
      'needs_investigation':{ cls: 'verdict-badge--needs-inv', label: 'NEEDS INV' },
    };

    const entry = map[verdict];
    if (entry) {
      span.className = 'verdict-badge ' + entry.cls;
      span.textContent = entry.label;
    } else if (analyzed) {
      span.className = 'verdict-badge verdict-badge--pending';
      span.textContent = 'PENDING';
    } else {
      return null;
    }

    return span;
  }

  updateTicketCount() {
    const el = document.getElementById('ticket-count');
    if (!el) return;
    const showing = this.tickets.length;
    const total = this.pagination.total;

    const hasFilter = this.filters.severity !== 'all'
                   || this.filters.status !== 'all'
                   || this.filters.verdict !== 'all'
                   || this.filters.search;

    if (hasFilter) {
      el.textContent = 'Showing ' + showing + ' of ' + total + ' tickets';
    } else {
      el.textContent = total + ' tickets';
    }
  }

  // ---- Analysis Banner ------------------------------------------------

  showAnalysisBanner() {
    let banner = document.getElementById('analysis-banner');
    if (!banner) {
      banner = document.createElement('div');
      banner.id = 'analysis-banner';
      banner.className = 'analysis-banner';

      const ticketList = document.querySelector('.ticket-list');
      if (ticketList) {
        ticketList.parentNode.insertBefore(banner, ticketList);
      }
    }

    banner.textContent = '';
    banner.classList.remove('fade-out');

    const header = document.createElement('div');
    header.className = 'analysis-banner-header';

    const spinner = document.createElement('span');
    spinner.className = 'analysis-banner-spinner';
    spinner.textContent = '\u27F3';
    header.appendChild(spinner);

    const cases = Array.from(this.analyzing).map(c => '#' + c).join(', ');
    const count = this.analyzing.size;
    const label = document.createElement('span');
    label.textContent = 'Analyzing ' + count + ' ticket' + (count !== 1 ? 's' : '') + ': ' + cases;
    header.appendChild(label);
    banner.appendChild(header);

    const bar = document.createElement('div');
    bar.className = 'analysis-banner-bar';
    const progress = document.createElement('div');
    progress.className = 'analysis-banner-progress';
    bar.appendChild(progress);
    banner.appendChild(bar);
  }

  hideAnalysisBanner() {
    if (this.analyzing.size > 0) {
      this.showAnalysisBanner();
      return;
    }

    const banner = document.getElementById('analysis-banner');
    if (banner) {
      banner.classList.add('fade-out');
      setTimeout(() => banner.remove(), 300);
    }
  }

  // ---- Batch Progress Banner ------------------------------------------

  _showBatchBanner(completed, total, currentCase) {
    let banner = document.getElementById('batch-progress-banner');
    if (!banner) {
      banner = document.createElement('div');
      banner.id = 'batch-progress-banner';
      banner.className = 'analysis-banner';
      const ticketList = document.querySelector('.ticket-list');
      if (ticketList) {
        ticketList.parentNode.insertBefore(banner, ticketList);
      }
    }

    banner.textContent = '';
    banner.classList.remove('fade-out');

    const header = document.createElement('div');
    header.className = 'analysis-banner-header';

    const spinner = document.createElement('span');
    spinner.className = 'analysis-banner-spinner';
    if (!this.prefersReducedMotion) {
      spinner.style.animation = 'spin 1s linear infinite';
    }
    spinner.textContent = '\u27F3';
    header.appendChild(spinner);

    const label = document.createElement('span');
    const pct = total > 0 ? Math.round((completed / total) * 100) : 0;
    let text = 'Analyzing tickets: ' + completed + '/' + total + ' complete (' + pct + '%)';
    if (currentCase) {
      text += ' \u2014 currently #' + currentCase;
    }
    label.textContent = text;
    header.appendChild(label);
    banner.appendChild(header);

    const bar = document.createElement('div');
    bar.className = 'analysis-banner-bar';
    const progress = document.createElement('div');
    progress.className = 'analysis-banner-progress';
    progress.style.width = pct + '%';
    bar.appendChild(progress);
    banner.appendChild(bar);
  }

  _hideBatchBanner() {
    const banner = document.getElementById('batch-progress-banner');
    if (banner) {
      banner.classList.add('fade-out');
      setTimeout(() => banner.remove(), 300);
    }
  }

  // ---- Analyze Ticket -------------------------------------------------

  analyzeTicket(caseNumber, button) {
    if (this.analyzing.has(caseNumber)) {
      this.showNotification('Ticket #' + caseNumber + ' is already being analyzed');
      return;
    }
    if (button.classList.contains('analyzing')) return;

    button.classList.add('analyzing');
    const iconEl = button.querySelector('.analyze-icon');
    const textEl = button.querySelector('.analyze-text');
    const originalIcon = iconEl ? iconEl.textContent : '';
    const originalText = textEl ? textEl.textContent : '';
    if (iconEl) {
      iconEl.textContent = '\u27F3';
      iconEl.style.display = 'inline-block';
      if (!this.prefersReducedMotion) {
        iconEl.style.animation = 'spin 1s linear infinite';
      }
    }
    if (textEl) textEl.textContent = 'Analyzing...';

    this.analyzing.add(caseNumber);
    this.showAnalysisBanner();
    this.showNotification('Starting analysis for #' + caseNumber + '...');

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 120000);

    fetch('/api/tickets/' + encodeURIComponent(caseNumber) + '/analyze', { method: 'POST', signal: controller.signal })
      .then(response => {
        if (!response.ok) throw new Error('Analysis failed (' + response.status + ')');
        return response.json();
      })
      .then(data => {
        clearTimeout(timeoutId);
        this.analyzing.delete(caseNumber);
        this.hideAnalysisBanner();

        if (this.ajaxActive) {
          this.fetchTickets();
        } else {
          const ticketItem = button.closest('.ticket-item');
          const warningTag = ticketItem ? ticketItem.querySelector('.ticket-tag--warning') : null;
          if (warningTag) warningTag.remove();

          button.classList.remove('analyzing');
          if (iconEl) { iconEl.textContent = '\u27F3'; iconEl.style.animation = ''; }
          if (textEl) textEl.textContent = 'Re-analyze';
          button.className = 'btn btn-reanalyze';

          // Add verdict badge if returned
          if (data.analysis && data.analysis.verdict) {
            const titleDiv = ticketItem ? ticketItem.querySelector('.ticket-title') : null;
            if (titleDiv) {
              const existing = titleDiv.querySelector('.verdict-badge');
              if (existing) existing.remove();
              const newBadge = this._createVerdictBadge(data.analysis.verdict.toLowerCase(), true);
              if (newBadge) titleDiv.appendChild(newBadge);
            }
          }
        }

        this.showNotification('Analysis complete for #' + caseNumber);
      })
      .catch(error => {
        clearTimeout(timeoutId);
        this.analyzing.delete(caseNumber);
        this.hideAnalysisBanner();

        button.classList.remove('analyzing');
        if (iconEl) { iconEl.textContent = originalIcon; iconEl.style.animation = ''; }
        if (textEl) textEl.textContent = originalText;

        const errorMsg = error.name === 'AbortError'
          ? 'Analysis timed out after 120 seconds'
          : 'Analysis failed: ' + error.message;
        this.showNotificationWithRetry(
          'Error for #' + caseNumber + ': ' + errorMsg,
          () => this.analyzeTicket(caseNumber, button)
        );
      });
  }

  // ---- Batch Analyze --------------------------------------------------

  batchAnalyze(button) {
    if (button.disabled || button.dataset.processing === 'true') return;
    button.disabled = true;
    button.dataset.processing = 'true';
    this._batchBtnRef = button;
    this._batchId = null;
    this._batchSuccessful = 0;
    this._batchFailed = 0;
    this._batchTotal = 0;

    this._setBatchButtonCancel(button);
    this.showNotification('Starting batch analysis...');

    const controller = new AbortController();
    this._batchAbortController = controller;

    fetch('/api/tickets/batch/stream?max_tickets=20', {
      method: 'POST',
      signal: controller.signal,
    })
      .then(response => {
        if (response.status === 409) {
          this.showNotification('A batch analysis is already running');
          this._resetBatchButton(button);
          return;
        }
        if (!response.ok) throw new Error('Batch stream failed (' + response.status + ')');
        return this._consumeSSEStream(response.body.getReader(), button);
      })
      .catch(error => {
        if (error.name === 'AbortError') return;
        this.showNotification('Batch analysis failed: ' + error.message);
        this._resetBatchButton(button);
        this._hideBatchBanner();
      });
  }

  async _consumeSSEStream(reader, button) {
    const decoder = new TextDecoder();
    let buffer = '';

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;

        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop();

        let currentEvent = null;
        for (const line of lines) {
          if (line.startsWith('event: ')) {
            currentEvent = line.substring(7).trim();
          } else if (line.startsWith('data: ') && currentEvent) {
            try {
              const data = JSON.parse(line.substring(6));
              this._handleSSEEvent(currentEvent, data, button);
            } catch (e) { /* skip malformed */ }
            currentEvent = null;
          }
        }
      }
    } catch (error) {
      if (error.name !== 'AbortError') {
        this.showNotification('Stream connection lost');
      }
    } finally {
      this._resetBatchButton(button);
      this._hideBatchBanner();
    }
  }

  _handleSSEEvent(eventType, data, button) {
    switch (eventType) {
      case 'batch_start':
        this._batchId = data.batch_id;
        this._batchTotal = data.total;
        this._batchSuccessful = 0;
        this._batchFailed = 0;
        if (data.total === 0) {
          this.showNotification('All tickets are already analyzed');
        } else {
          this._showBatchBanner(0, data.total, null);
        }
        break;

      case 'ticket_start':
        this._showBatchBanner(
          this._batchSuccessful + this._batchFailed,
          data.total,
          data.case_number
        );
        break;

      case 'ticket_complete':
        this._batchSuccessful++;
        this._showBatchBanner(
          this._batchSuccessful + this._batchFailed,
          data.total,
          null
        );
        this._updateTicketInDOM(data.case_number, data.verdict);
        break;

      case 'ticket_error':
        this._batchFailed++;
        this._showBatchBanner(
          this._batchSuccessful + this._batchFailed,
          data.total,
          null
        );
        this.showNotification('Error for #' + data.case_number + ': ' + data.error);
        break;

      case 'batch_complete': {
        const msg = 'Batch complete: ' + data.successful + '/' + data.total + ' analyzed'
          + (data.circuit_breaker ? ' (stopped early due to errors)' : '');
        this.showNotification(msg);
        this._resetBatchButton(button);
        this._hideBatchBanner();
        this.fetchTickets();
        break;
      }

      case 'batch_cancelled': {
        const msg = 'Batch cancelled: ' + data.successful + '/' + data.total + ' completed before cancel';
        this.showNotification(msg);
        this._resetBatchButton(button);
        this._hideBatchBanner();
        this.fetchTickets();
        break;
      }
    }
  }

  _cancelBatch() {
    if (!this._batchId) return;
    fetch('/api/tickets/batch/' + this._batchId, { method: 'DELETE' })
      .catch(() => {
        if (this._batchAbortController) {
          this._batchAbortController.abort();
        }
      });
  }

  _updateTicketInDOM(caseNumber, verdict) {
    const ticketItem = document.querySelector('[data-case="' + caseNumber + '"]');
    if (!ticketItem) return;

    ticketItem.dataset.analyzed = 'true';
    ticketItem.dataset.verdict = (verdict || '').toLowerCase();

    const warningTag = ticketItem.querySelector('.ticket-tag--warning');
    if (warningTag) warningTag.remove();

    const existingBadge = ticketItem.querySelector('[data-testid="verdict-badge"]');
    const newBadge = this._createVerdictBadge((verdict || '').toLowerCase(), true);
    if (existingBadge && newBadge) {
      existingBadge.replaceWith(newBadge);
    } else if (newBadge) {
      const titleDiv = ticketItem.querySelector('.ticket-title');
      if (titleDiv) titleDiv.appendChild(newBadge);
    }

    const btn = ticketItem.querySelector('.btn-analyze, .btn-reanalyze');
    if (btn) {
      btn.className = 'btn btn-reanalyze';
      btn.title = 'Re-run AI Analysis';
      const iconEl = btn.querySelector('.analyze-icon');
      const textEl = btn.querySelector('.analyze-text');
      if (iconEl) { iconEl.textContent = '\u27F3'; iconEl.style.animation = ''; }
      if (textEl) textEl.textContent = 'Re-analyze';
    }
  }

  _setBatchButtonCancel(button) {
    button.disabled = false;
    button.textContent = '';
    button.className = 'btn btn-danger';
    const stopIcon = document.createElement('span');
    stopIcon.textContent = '\u25A0';
    stopIcon.setAttribute('aria-hidden', 'true');
    const stopText = document.createElement('span');
    stopText.textContent = ' Cancel';
    button.appendChild(stopIcon);
    button.appendChild(stopText);
    button.onclick = (e) => {
      e.preventDefault();
      this._cancelBatch();
      button.disabled = true;
      stopText.textContent = ' Cancelling...';
    };
  }

  _resetBatchButton(button) {
    button.disabled = false;
    button.dataset.processing = 'false';
    button.className = 'btn btn-primary';
    button.textContent = '';
    button.onclick = null;
    const playIcon = document.createElement('span');
    playIcon.textContent = '\u25B6';
    playIcon.setAttribute('aria-hidden', 'true');
    const playText = document.createElement('span');
    playText.textContent = ' Analyze All';
    button.appendChild(playIcon);
    button.appendChild(playText);
    button.addEventListener('click', () => this.batchAnalyze(button));
    this._batchAbortController = null;
    this._batchId = null;
  }

  // ---- Refresh --------------------------------------------------------

  async refreshData() {
    if (this._isRefreshing) return;
    this._isRefreshing = true;

    const refreshBtn = document.getElementById('btn-refresh');
    if (!refreshBtn) { this._isRefreshing = false; return; }
    const icon = refreshBtn.querySelector('span:first-child');

    if (icon && !this.prefersReducedMotion) {
      icon.style.display = 'inline-block';
      icon.style.animation = 'spin 1s linear infinite';
    }
    refreshBtn.disabled = true;

    try {
      const results = await Promise.allSettled([
        this.fetchTickets(),
        this.refreshStats(),
        window.dashboardCharts ? window.dashboardCharts.refreshAll() : Promise.resolve(),
      ]);
      const failed = results.filter(r => r.status === 'rejected');
      if (failed.length === results.length) {
        this.showNotificationWithRetry('Refresh failed', () => this.refreshData());
      } else if (failed.length > 0) {
        this.showNotification('Dashboard partially refreshed');
        this.startAutoRefresh();
      } else {
        this.showNotification('Dashboard refreshed');
        this.startAutoRefresh();
      }
    } catch (err) {
      this.showNotificationWithRetry('Refresh failed', () => this.refreshData());
    } finally {
      if (icon) icon.style.animation = '';
      refreshBtn.disabled = false;
      this._isRefreshing = false;
    }
  }

  // ---- Stats Refresh --------------------------------------------------

  async refreshStats() {
    try {
      const resp = await fetch('/api/dashboard/verdict-stats');
      if (!resp.ok) return;
      const stats = await resp.json();
      if (!stats || !stats.verdicts) return;

      const updates = {
        'stat-coverage-value': (stats.coverage_pct || 0) + '%',
        'stat-fps-caught-value': String(stats.fps_caught || 0),
        'stat-threats-noise-value': String(stats.threats_in_noise || 0),
        'stat-processing-time-value': (stats.avg_processing_time_sec || 0) + 's',
        'stat-accuracy-value': (stats.verdict_accuracy?.accuracy_pct || 0) + '%',
      };

      for (const [testId, value] of Object.entries(updates)) {
        const el = document.querySelector('[data-testid="' + testId + '"]');
        if (el) el.textContent = value;
      }

      const container = document.querySelector('.donut-container');
      if (container && stats.verdicts) {
        container.dataset.tp = stats.verdicts.true_positive || 0;
        container.dataset.fp = stats.verdicts.false_positive || 0;
        container.dataset.benign = stats.verdicts.benign_activity || 0;
        container.dataset.needsInv = stats.verdicts.needs_investigation || 0;
        this.renderDonutChart();
      }

      this.animateStatCards();
    } catch (err) {
    }
  }

  // ---- Auto-Refresh ---------------------------------------------------

  startAutoRefresh() {
    this.stopAutoRefresh();
    let remaining = this.autoRefreshSeconds;
    this.updateRefreshBadge(remaining);

    this.autoRefreshCountdown = setInterval(() => {
      remaining--;
      this.updateRefreshBadge(remaining);
      if (remaining <= 0) {
        this.refreshData();
        remaining = this.autoRefreshSeconds;
      }
    }, 1000);
  }

  stopAutoRefresh() {
    if (this.autoRefreshCountdown) {
      clearInterval(this.autoRefreshCountdown);
      this.autoRefreshCountdown = null;
    }
    this.updateRefreshBadge(null);
  }

  updateRefreshBadge(seconds) {
    const refreshBtn = document.getElementById('btn-refresh');
    if (!refreshBtn) return;
    let badge = refreshBtn.querySelector('.refresh-countdown');
    if (seconds === null) {
      if (badge) badge.remove();
      return;
    }
    if (!badge) {
      badge = document.createElement('span');
      badge.className = 'refresh-countdown';
      badge.style.cssText = 'font-size:11px;opacity:0.6;margin-left:4px;';
      refreshBtn.appendChild(badge);
    }
    badge.textContent = seconds + 's';
  }

  setupVisibilityHandler() {
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        this.stopAutoRefresh();
      } else {
        this.startAutoRefresh();
      }
    });
  }

  // ---- Anomaly Alerts ---------------------------------------------------

  async loadAnomalyAlerts() {
    try {
      const res = await fetch('/api/dashboard/anomalies?days=1');
      if (!res.ok) return;
      const data = await res.json();
      if (!data.anomalies || data.anomalies.length === 0) return;

      const banner = document.createElement('div');
      banner.className = 'anomaly-banner';
      banner.setAttribute('role', 'alert');
      banner.style.cssText = 'background:rgba(239,68,68,0.1);border:1px solid rgba(239,68,68,0.3);border-radius:8px;padding:0.75rem 1rem;margin:0 1.5rem 1rem;display:flex;align-items:center;gap:0.75rem;';

      const icon = document.createElement('span');
      icon.textContent = '\u26A0';
      icon.style.fontSize = '1.25rem';

      const text = document.createElement('span');
      text.style.color = '#fca5a5';
      const count = data.anomalies.length;
      const highSev = data.anomalies.filter(a => a.severity === 'high' || a.severity === 'critical').length;
      text.textContent = count + ' anomal' + (count === 1 ? 'y' : 'ies') + ' detected in the last 24 hours' +
          (highSev > 0 ? ' (' + highSev + ' high/critical)' : '');

      const dismiss = document.createElement('button');
      dismiss.textContent = '\u2715';
      dismiss.style.cssText = 'margin-left:auto;background:none;border:none;color:#fca5a5;cursor:pointer;font-size:1rem;padding:0.25rem;';
      dismiss.addEventListener('click', () => banner.remove());

      banner.appendChild(icon);
      banner.appendChild(text);
      banner.appendChild(dismiss);

      const main = document.querySelector('.main-content') || document.querySelector('main');
      const firstChild = main ? main.firstElementChild : null;
      if (firstChild) {
        firstChild.after(banner);
      }
    } catch (err) {
      console.debug('Failed to load anomaly alerts:', err);
    }
  }

  // ---- Cost Widget ------------------------------------------------------

  async loadCostWidget() {
    try {
      const res = await fetch('/api/dashboard/cost?days=7');
      if (!res.ok) return;
      const data = await res.json();

      const roiEl = document.getElementById('cost-roi-value');
      const detailEl = document.getElementById('cost-detail');
      const hoursEl = document.getElementById('hours-saved-value');
      const hoursDetailEl = document.getElementById('hours-detail');

      if (roiEl) roiEl.textContent = (data.roi_percent || 0) + '%';
      if (detailEl) detailEl.textContent = '$' + (data.labor_savings_usd || 0) + ' saved / $' + (data.ai_cost_usd || 0) + ' cost';
      if (hoursEl) hoursEl.textContent = (data.hours_saved || 0) + 'h';
      if (hoursDetailEl) hoursDetailEl.textContent = (data.tickets_processed || 0) + ' tickets this week';
    } catch (err) {
      console.debug('Failed to load cost widget:', err);
    }
  }

  // ---- Device Risk Widget -----------------------------------------------

  async loadDeviceRisk() {
    try {
      const res = await fetch('/api/dashboard/device-risk-map?limit=5');
      if (!res.ok) return;
      const data = await res.json();
      const devices = data.devices || [];

      const countEl = document.getElementById('risk-devices-count');
      const listEl = document.getElementById('risk-devices-list');

      const highRisk = devices.filter(d => (d.risk_score || 0) >= 70);
      if (countEl) countEl.textContent = highRisk.length;
      if (listEl) {
        if (highRisk.length === 0) {
          listEl.textContent = 'No high-risk devices';
        } else {
          listEl.textContent = highRisk.slice(0, 3).map(d => d.hostname || 'unknown').join(', ');
        }
      }
    } catch (err) {
      console.debug('Failed to load device risk:', err);
    }
  }

  // ---- Cleanup ---------------------------------------------------------

  destroy() {
    this.stopAutoRefresh();
    clearTimeout(this.searchTimeout);
    if (this.ticketObserver) {
      this.ticketObserver.disconnect();
      this.ticketObserver = null;
    }
    if (this.fetchController) {
      this.fetchController.abort();
      this.fetchController = null;
    }
    this.activeAnimations.forEach(id => cancelAnimationFrame(id));
    this.activeAnimations.clear();
  }

  // ---- Utilities ------------------------------------------------------

  truncate(str, maxLen) {
    if (!str || str.length <= maxLen) return str;
    return str.substring(0, maxLen) + '...';
  }

  showNotification(message, duration) {
    duration = duration || 3000;
    const existingToasts = document.querySelectorAll('.toast-notification');
    const offset = existingToasts.length * 70;

    const toast = document.createElement('div');
    toast.className = 'toast-notification';
    toast.style.cssText = 'position:fixed;bottom:' + (2 + offset / 16) + 'rem;right:2rem;background:var(--color-bg-elevated, #1a2332);color:var(--color-text-primary, #e8edf3);padding:1rem 1.5rem;border-radius:8px;border:1px solid var(--color-border-bright, #2a3a4a);box-shadow:0 8px 24px rgba(0,0,0,0.5);z-index:var(--z-toast, 1000);font-size:14px;font-weight:500;max-width:400px;animation:slideInRight 0.3s ease-out;';
    toast.textContent = message;

    document.body.appendChild(toast);

    setTimeout(() => {
      toast.remove();
      this.restackToasts();
    }, duration);
  }

  showNotificationWithRetry(message, retryCallback, duration) {
    duration = duration || 5000;
    const existingToasts = document.querySelectorAll('.toast-notification');
    const offset = existingToasts.length * 70;

    const toast = document.createElement('div');
    toast.className = 'toast-notification';
    toast.style.cssText = 'position:fixed;bottom:' + (2 + offset / 16) + 'rem;right:2rem;background:var(--color-bg-elevated, #1a2332);color:var(--color-text-primary, #e8edf3);padding:1rem 1.5rem;border-radius:8px;border:1px solid var(--color-border-bright, #2a3a4a);box-shadow:0 8px 24px rgba(0,0,0,0.5);z-index:var(--z-toast, 1000);font-size:14px;font-weight:500;display:flex;align-items:center;gap:1rem;max-width:480px;animation:slideInRight 0.3s ease-out;';

    const messageSpan = document.createElement('span');
    messageSpan.textContent = message;
    toast.appendChild(messageSpan);

    if (retryCallback) {
      const retryBtn = document.createElement('button');
      retryBtn.textContent = 'Retry';
      retryBtn.style.cssText = 'padding:4px 12px;border-radius:4px;border:1px solid currentColor;background:transparent;color:inherit;cursor:pointer;white-space:nowrap;font-size:13px;';
      retryBtn.onclick = () => {
        toast.remove();
        this.restackToasts();
        retryCallback();
      };
      toast.appendChild(retryBtn);
    }

    document.body.appendChild(toast);

    setTimeout(() => {
      toast.remove();
      this.restackToasts();
    }, duration);
  }

  restackToasts() {
    document.querySelectorAll('.toast-notification').forEach((t, i) => {
      t.style.bottom = (2 + (i * 70 / 16)) + 'rem';
    });
  }

  // ---- Loading State --------------------------------------------------

  showLoadingState() {
    const list = document.querySelector('.ticket-list');
    if (!list) return;
    list.classList.add('loading');
    list.textContent = '';
    for (let i = 0; i < 5; i++) {
      const skeleton = document.createElement('div');
      skeleton.className = 'skeleton-ticket';
      list.appendChild(skeleton);
    }
  }

  hideLoadingState() {
    const list = document.querySelector('.ticket-list');
    if (list) {
      list.classList.remove('loading');
      list.querySelectorAll('.skeleton-ticket').forEach(s => s.remove());
    }
  }
}

class KeyboardShortcuts {
  constructor() {
    this.setupShortcuts();
  }

  _isInputFocused() {
    const tag = document.activeElement?.tagName?.toLowerCase();
    return tag === 'input' || tag === 'textarea' || tag === 'select' || document.activeElement?.isContentEditable;
  }

  setupShortcuts() {
    document.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key === 'k') {
        e.preventDefault();
        document.querySelector('.search-input')?.focus();
      }
      if ((e.metaKey || e.ctrlKey) && e.key === 'r') {
        e.preventDefault();
        document.querySelector('.top-bar-actions .btn:not(.btn-primary)')?.click();
      }
      if (e.key === 'Escape') {
        const helpOverlay = document.querySelector('.keyboard-help-overlay');
        if (helpOverlay) { helpOverlay.remove(); return; }
        const searchInput = document.querySelector('.search-input');
        if (searchInput && searchInput === document.activeElement) {
          searchInput.value = '';
          searchInput.dispatchEvent(new Event('input'));
          searchInput.blur();
        }
      }
      if (e.key === '?' && !this._isInputFocused()) {
        e.preventDefault();
        this.showKeyboardHelp();
      }
    });
  }

  showKeyboardHelp() {
    const existing = document.querySelector('.keyboard-help-overlay');
    if (existing) { existing.remove(); return; }

    const overlay = document.createElement('div');
    overlay.className = 'keyboard-help-overlay';
    overlay.setAttribute('role', 'dialog');
    overlay.setAttribute('aria-label', 'Keyboard shortcuts');

    const shortcuts = [
      ['Ctrl/Cmd + K', 'Focus search'],
      ['Ctrl/Cmd + R', 'Refresh dashboard'],
      ['Esc', 'Clear search / Close dialog'],
      ['?', 'Show this help']
    ];

    const content = document.createElement('div');
    content.className = 'keyboard-help-content';
    content.style.cssText = 'background:#1e1e2e;border-radius:12px;padding:2rem;max-width:400px;width:90vw;color:#e0e0e0;';

    const heading = document.createElement('h2');
    heading.textContent = 'Keyboard Shortcuts';
    heading.style.cssText = 'margin:0 0 1.5rem;font-size:1.25rem;color:#fff;';
    content.appendChild(heading);

    shortcuts.forEach(([key, desc]) => {
      const row = document.createElement('div');
      row.style.cssText = 'display:flex;justify-content:space-between;align-items:center;padding:0.5rem 0;border-bottom:1px solid rgba(255,255,255,0.1);';
      const descSpan = document.createElement('span');
      descSpan.textContent = desc;
      const kbd = document.createElement('kbd');
      kbd.textContent = key;
      kbd.style.cssText = 'background:rgba(255,255,255,0.1);padding:0.25rem 0.5rem;border-radius:4px;font-family:monospace;font-size:0.85rem;';
      row.appendChild(descSpan);
      row.appendChild(kbd);
      content.appendChild(row);
    });

    const closeBtn = document.createElement('button');
    closeBtn.textContent = 'Close';
    closeBtn.style.cssText = 'margin-top:1.5rem;width:100%;padding:0.5rem;background:rgba(255,255,255,0.1);border:1px solid rgba(255,255,255,0.2);border-radius:6px;color:#fff;cursor:pointer;font-size:0.9rem;';
    content.appendChild(closeBtn);

    overlay.appendChild(content);
    overlay.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,0.6);display:flex;justify-content:center;align-items:center;z-index:9999;';

    const close = () => overlay.remove();
    closeBtn.addEventListener('click', close);
    overlay.addEventListener('click', (e) => { if (e.target === overlay) close(); });

    document.body.appendChild(overlay);
    closeBtn.focus();
  }
}

// Initialize on DOM ready
document.addEventListener('DOMContentLoaded', () => {
  window.dashboardV2 = new DashboardV2();
  window.shortcuts = new KeyboardShortcuts();

  document.documentElement.style.scrollBehavior = 'smooth';
});

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { DashboardV2, KeyboardShortcuts };
}
