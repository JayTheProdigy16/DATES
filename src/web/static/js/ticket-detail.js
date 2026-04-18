/**
 * EVAA Ticket Detail Page - Interactive Behaviors
 */

class TicketDetailState {
  constructor() {
    this.ticketId = this.extractTicketId();
    this.prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    this.timelineObserver = null;
    this.init();
  }

  init() {
    this.setupSidebarToggle();
    this.setupActionButtons();
    this.setupCopyToClipboard();
    this.setupExpandableSections();
    this.animateTimeline();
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

  extractTicketId() {
    const idElement = document.querySelector('.ticket-id-large');
    return idElement ? idElement.textContent : null;
  }

  setupActionButtons() {
    // Quick action buttons
    const actionButtons = document.querySelectorAll('.action-btn');
    actionButtons.forEach(btn => {
      btn.addEventListener('click', (e) => {
        const actionName = btn.textContent.trim();
        this.handleAction(actionName, btn);
      });
    });

    // Primary actions - use specific IDs to avoid hijacking the analyze button
    const assignBtn = document.getElementById('btn-assign');
    if (assignBtn) {
      assignBtn.addEventListener('click', () => {
        this.assignToMe();
      });
    }

    const resolveBtn = document.getElementById('btn-resolve');
    if (resolveBtn) {
      resolveBtn.addEventListener('click', () => {
        this.markResolved();
      });
    }
  }

  handleAction(actionName, button) {
    // Visual feedback
    const originalText = button.textContent;
    button.style.transform = 'scale(0.95)';

    setTimeout(() => {
      button.style.transform = '';
      this.showToast(`${actionName} - Coming soon!`);
    }, 150);
  }

  assignToMe() {
    const metaValue = document.querySelector('.meta-item:nth-child(4) .meta-value');
    if (metaValue) {
      metaValue.textContent = 'You';
      metaValue.style.color = 'var(--color-accent)';
      this.showToast('Ticket assigned to you');
    }
  }

  markResolved() {
    const statusIndicator = document.querySelector('.status-indicator');
    if (!statusIndicator) return;

    const statusDot = statusIndicator.querySelector('.status-dot');
    const statusText = statusIndicator.querySelector('span:last-child');

    if (statusDot && statusText) {
      statusDot.style.background = 'var(--color-success)';
      statusText.textContent = 'Resolved';
      this.showToast('Ticket marked as resolved');

      setTimeout(() => {
        const header = document.querySelector('.ticket-header');
        if (header) header.style.opacity = '0.6';
      }, 500);
    }
  }

  setupCopyToClipboard() {
    // Make IOC values copyable
    const iocValues = document.querySelectorAll('.ioc-value');
    iocValues.forEach(ioc => {
      ioc.style.cursor = 'pointer';
      ioc.title = 'Click to copy';

      ioc.addEventListener('click', () => {
        const text = ioc.textContent;
        navigator.clipboard.writeText(text).then(() => {
          const originalBg = ioc.style.background;
          ioc.style.background = 'var(--color-accent-glow)';
          ioc.style.borderColor = 'var(--color-accent)';

          setTimeout(() => {
            ioc.style.background = originalBg;
            ioc.style.borderColor = '';
          }, 300);

          this.showToast('Copied to clipboard');
        }).catch(() => {
          this.showToast('Copy failed - use HTTPS for clipboard access');
        });
      });
    });

    // Make context values copyable
    const contextValues = document.querySelectorAll('.context-value.mono');
    contextValues.forEach(value => {
      value.style.cursor = 'pointer';
      value.title = 'Click to copy';

      value.addEventListener('click', () => {
        navigator.clipboard.writeText(value.textContent).then(() => {
          this.showToast('Copied: ' + value.textContent);
        }).catch(() => {
          this.showToast('Copy failed - use HTTPS for clipboard access');
        });
      });
    });
  }

  setupExpandableSections() {
    // Make card headers collapsible
    const cardHeaders = document.querySelectorAll('.card-header');
    cardHeaders.forEach(header => {
      const card = header.parentElement;
      const content = card.querySelector('.card-content');

      // Add expand/collapse indicator
      const indicator = document.createElement('span');
      indicator.textContent = '▼';
      indicator.style.cssText = `
        font-size: 12px;
        margin-left: auto;
        transition: transform 0.3s;
        cursor: pointer;
        user-select: none;
      `;
      header.appendChild(indicator);

      header.style.cursor = 'pointer';
      header.addEventListener('click', () => {
        const isCollapsed = content.style.display === 'none';

        if (isCollapsed) {
          content.style.display = 'block';
          indicator.style.transform = 'rotate(0deg)';
        } else {
          content.style.display = 'none';
          indicator.style.transform = 'rotate(-90deg)';
        }
      });
    });
  }

  animateTimeline() {
    const timelineItems = document.querySelectorAll('.timeline-item');

    if (this.prefersReducedMotion) {
      timelineItems.forEach(item => {
        item.style.opacity = '1';
        item.style.transform = 'none';
      });
      return;
    }

    this.timelineObserver = new IntersectionObserver((entries) => {
      entries.forEach(entry => {
        if (entry.isIntersecting) {
          entry.target.style.transition = 'all 0.4s cubic-bezier(0.16, 1, 0.3, 1)';
          entry.target.style.opacity = '1';
          entry.target.style.transform = 'translateX(0)';
          this.timelineObserver.unobserve(entry.target);
        }
      });
    }, { threshold: 0.1 });

    timelineItems.forEach(item => {
      item.style.opacity = '0';
      item.style.transform = 'translateX(-20px)';
      this.timelineObserver.observe(item);
    });
  }

  showToast(message, duration = 3000) {
    const existingToasts = document.querySelectorAll('.toast-notification');
    const offset = existingToasts.length * 70;

    const toast = document.createElement('div');
    toast.className = 'toast-notification';
    toast.textContent = message;
    toast.style.cssText = `
      position: fixed;
      bottom: ${2 + offset / 16}rem;
      right: 2rem;
      background: var(--color-bg-elevated, #1a2332);
      color: var(--color-text-primary, #e8edf3);
      padding: 1rem 1.5rem;
      border-radius: 8px;
      border: 1px solid var(--color-border-bright, #2a3a4a);
      box-shadow: 0 8px 24px rgba(0,0,0,0.5);
      z-index: 1000;
      animation: slideInRight 0.3s ease-out, fadeOut 0.3s ease-out ${(duration - 300) / 1000}s;
      font-size: 14px;
      font-weight: 500;
      max-width: 400px;
    `;

    if (!document.getElementById('toast-animations')) {
      const style = document.createElement('style');
      style.id = 'toast-animations';
      style.textContent = `
        @keyframes slideInRight {
          from {
            transform: translateX(400px);
            opacity: 0;
          }
          to {
            transform: translateX(0);
            opacity: 1;
          }
        }
        @keyframes fadeOut {
          from {
            opacity: 1;
          }
          to {
            opacity: 0;
          }
        }
      `;
      document.head.appendChild(style);
    }

    document.body.appendChild(toast);
    setTimeout(() => {
      toast.remove();
      // Restack remaining toasts
      document.querySelectorAll('.toast-notification').forEach((t, i) => {
        t.style.bottom = `${2 + (i * 70) / 16}rem`;
      });
    }, duration);
  }
}

// Keyboard shortcuts for detail page
class DetailKeyboardShortcuts {
  constructor() {
    this.setupShortcuts();
  }

  setupShortcuts() {
    document.addEventListener('keydown', (e) => {
      // A - Assign to me
      if (e.key === 'a' && !this.isInputFocused()) {
        e.preventDefault();
        document.getElementById('btn-assign')?.click();
      }

      // R - Re-analyze ticket
      if (e.key === 'r' && !this.isInputFocused()) {
        e.preventDefault();
        const analyzeBtn = document.querySelector('[onclick*="analyzeThisTicket"]');
        if (analyzeBtn) analyzeBtn.click();
      }

      // M - Mark resolved
      if (e.key === 'm' && !this.isInputFocused()) {
        e.preventDefault();
        document.getElementById('btn-resolve')?.click();
      }

      // ? - Show keyboard shortcuts help
      if (e.key === '?' && !this.isInputFocused()) {
        e.preventDefault();
        this.showHelp();
      }

      // Escape - Go back (only if no overlay is open and not in an input)
      if (e.key === 'Escape' && !document.querySelector('.keyboard-help-overlay') && !this.isInputFocused()) {
        window.history.back();
      }
    });
  }

  isInputFocused() {
    const activeElement = document.activeElement;
    return activeElement.tagName === 'INPUT' ||
           activeElement.tagName === 'TEXTAREA' ||
           activeElement.tagName === 'SELECT' ||
           activeElement.isContentEditable;
  }

  showHelp() {
    const existing = document.querySelector('.keyboard-help-overlay');
    if (existing) {
      existing.remove();
      return;
    }

    const overlay = document.createElement('div');
    overlay.className = 'keyboard-help-overlay';
    overlay.setAttribute('role', 'dialog');
    overlay.setAttribute('aria-label', 'Keyboard shortcuts');

    const content = document.createElement('div');
    content.className = 'keyboard-help-content';

    const heading = document.createElement('h2');
    heading.textContent = 'Keyboard Shortcuts';
    content.appendChild(heading);

    const shortcuts = [
      ['R', 'Re-analyze ticket'],
      ['A', 'Assign to me'],
      ['M', 'Mark resolved'],
      ['?', 'Show this help'],
      ['Esc', 'Close dialog / Go back']
    ];

    shortcuts.forEach(([key, desc]) => {
      const row = document.createElement('div');
      row.className = 'shortcut-row';

      const descSpan = document.createElement('span');
      descSpan.textContent = desc;

      const kbd = document.createElement('kbd');
      kbd.textContent = key;

      row.appendChild(descSpan);
      row.appendChild(kbd);
      content.appendChild(row);
    });

    const closeBtn = document.createElement('button');
    closeBtn.className = 'btn';
    closeBtn.style.cssText = 'margin-top:1.5rem;width:100%;';
    closeBtn.textContent = 'Close';
    content.appendChild(closeBtn);

    overlay.appendChild(content);

    // Inject styles for the overlay if not present
    if (!document.getElementById('keyboard-help-styles')) {
      const style = document.createElement('style');
      style.id = 'keyboard-help-styles';
      style.textContent = [
        '.keyboard-help-overlay { position:fixed; inset:0; background:rgba(0,0,0,0.6); display:flex; align-items:center; justify-content:center; z-index:2000; }',
        '.keyboard-help-content { background:var(--color-bg-elevated, #1a2332); color:var(--color-text-primary, #e8edf3); border:1px solid var(--color-border-bright, #2a3a4a); border-radius:12px; padding:2rem; min-width:320px; max-width:400px; box-shadow:0 16px 48px rgba(0,0,0,0.6); }',
        '.keyboard-help-content h2 { margin:0 0 1.5rem 0; font-size:18px; font-weight:600; }',
        '.shortcut-row { display:flex; justify-content:space-between; align-items:center; padding:0.5rem 0; border-bottom:1px solid var(--color-border, #1e2d3d); }',
        '.shortcut-row:last-of-type { border-bottom:none; }',
        '.shortcut-row kbd { background:var(--color-bg-card, #111a24); border:1px solid var(--color-border-bright, #2a3a4a); border-radius:4px; padding:2px 8px; font-family:monospace; font-size:13px; min-width:28px; text-align:center; }'
      ].join('\n');
      document.head.appendChild(style);
    }

    function close() {
      overlay.remove();
    }

    closeBtn.addEventListener('click', close);
    overlay.addEventListener('click', (e) => {
      if (e.target === overlay) close();
    });
    document.addEventListener('keydown', function escHandler(e) {
      if (e.key === 'Escape') {
        close();
        document.removeEventListener('keydown', escHandler);
      }
    });

    document.body.appendChild(overlay);
    closeBtn.focus();
  }
}

// Standalone toast helper for use outside class context
function showToast(message, duration = 3000) {
  if (window.ticketDetail) {
    window.ticketDetail.showToast(message, duration);
  } else {
    // Fallback before TicketDetailState is initialized
    const toast = document.createElement('div');
    toast.className = 'toast-notification';
    toast.textContent = message;
    toast.style.cssText = 'position:fixed;bottom:2rem;right:2rem;background:#1a2332;color:#e8edf3;padding:1rem 1.5rem;border-radius:8px;border:1px solid #2a3a4a;box-shadow:0 8px 24px rgba(0,0,0,0.5);z-index:1000;font-size:14px;font-weight:500;max-width:400px;';
    document.body.appendChild(toast);
    setTimeout(() => toast.remove(), duration);
  }
}

// Analyze ticket function (used by top bar button and Quick Actions)
async function analyzeThisTicket(button) {
  if (!button || button.disabled) return;

  const caseNumber = button.dataset.case ||
    document.querySelector('.ticket-id-large')?.textContent?.replace('#', '').trim() ||
    document.querySelector('.breadcrumb-current')?.textContent?.replace('#', '').trim();

  if (!caseNumber) {
    showToast('Error: could not determine case number');
    return;
  }

  // Disable button and show loading
  button.disabled = true;
  button.setAttribute('aria-busy', 'true');

  const iconEl = button.querySelector('.analyze-icon');
  const textEl = button.querySelector('.analyze-text');
  const originalIcon = iconEl ? iconEl.textContent : '';
  const originalText = textEl ? textEl.textContent : 'Analyze';

  if (iconEl) iconEl.textContent = '\u27F3';
  if (textEl) textEl.textContent = 'Analyzing...';
  button.style.opacity = '0.7';

  // Add spin animation only if motion is allowed
  const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (iconEl) {
    iconEl.style.display = 'inline-block';
    if (!prefersReducedMotion) {
      iconEl.style.animation = 'spin 1s linear infinite';
    }
  }

  showToast(`Starting analysis for #${caseNumber}...`);

  try {
    const resp = await fetch('/api/tickets/' + encodeURIComponent(caseNumber) + '/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' }
    });

    if (!resp.ok) {
      let message;
      if (resp.status >= 500) {
        message = 'Server error during analysis. Please try again.';
      } else if (resp.status === 429) {
        message = 'Too many requests. Please wait a moment.';
      } else {
        message = 'Analysis failed (error ' + resp.status + ')';
      }
      throw new Error(message);
    }

    await resp.json();
    showToast('Analysis complete! Refreshing...');
    setTimeout(() => window.location.reload(), 1000);
  } catch (err) {
    showToast(err.message || 'Analysis failed. Please try again.');

    // Restore button
    button.disabled = false;
    button.setAttribute('aria-busy', 'false');
    button.style.opacity = '';
    if (iconEl) {
      iconEl.textContent = originalIcon;
      iconEl.style.animation = '';
    }
    if (textEl) textEl.textContent = originalText;
  }
}

// Initialize on DOM ready
document.addEventListener('DOMContentLoaded', () => {
  window.ticketDetail = new TicketDetailState();
  window.detailShortcuts = new DetailKeyboardShortcuts();

  // Add spin keyframes if not present
  if (!document.getElementById('detail-spin-animation')) {
    const style = document.createElement('style');
    style.id = 'detail-spin-animation';
    style.textContent = '@keyframes spin { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }';
    document.head.appendChild(style);
  }

});
