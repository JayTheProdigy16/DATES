/**
 * EVAA Ticket Detail V2 - Interactive Behaviors
 *
 * Handles:
 *   - Collapsible sections (original alert, timeline, confidence, FP assessment)
 *   - Investigation timeline step expand/collapse
 *   - IOC value copy-to-clipboard
 *   - Analyst feedback form submission
 *   - Smooth animations with reduced-motion support
 *
 * Depends on:
 *   - ticket-detail.js (TicketDetailState, DetailKeyboardShortcuts, showToast, analyzeThisTicket)
 */

class TicketDetailV2 {
  constructor() {
    this.prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    this.feedbackState = {
      type: null,       // 'agree' | 'disagree' | 'override'
      overrideValue: null
    };
    this.init();
  }

  init() {
    this.setupCollapsibleSections();
    this.setupInvestigationTimeline();
    this.setupToolDetailToggles();
    this.setupIOCCopy();
    this.setupCopyAnalysis();
    this.setupFeedbackForm();
  }

  // ---------------------------------------------------------------
  // Collapsible sections (v2-collapsible)
  // ---------------------------------------------------------------

  setupCollapsibleSections() {
    const headers = document.querySelectorAll('[data-toggle="collapsible"]');
    headers.forEach(header => {
      header.addEventListener('click', () => this._toggleCollapsible(header));
      header.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          this._toggleCollapsible(header);
        }
      });
    });
  }

  _toggleCollapsible(header) {
    const parent = header.closest('.v2-collapsible');
    if (!parent) return;

    const body = parent.querySelector('.v2-collapsible__body');
    const chevron = header.querySelector('.v2-collapsible__chevron');
    if (!body) return;

    const isCurrentlyCollapsed = body.classList.contains('v2-collapsible__body--collapsed');

    if (isCurrentlyCollapsed) {
      // Expand: remove collapsed class, measure height, animate
      body.classList.remove('v2-collapsible__body--collapsed');
      body.style.maxHeight = body.scrollHeight + 'px';
      header.setAttribute('aria-expanded', 'true');
      if (chevron) chevron.classList.remove('v2-collapsible__chevron--rotated');

      // After transition, remove max-height so content can reflow
      const onEnd = () => {
        body.style.maxHeight = '';
        body.removeEventListener('transitionend', onEnd);
      };
      body.addEventListener('transitionend', onEnd);
    } else {
      // Collapse: set explicit height first, then trigger collapse
      body.style.maxHeight = body.scrollHeight + 'px';
      // Force reflow
      void body.offsetHeight;
      body.classList.add('v2-collapsible__body--collapsed');
      body.style.maxHeight = '0';
      header.setAttribute('aria-expanded', 'false');
      if (chevron) chevron.classList.add('v2-collapsible__chevron--rotated');
    }
  }

  // ---------------------------------------------------------------
  // Investigation timeline step expand/collapse
  // ---------------------------------------------------------------

  setupInvestigationTimeline() {
    const stepHeaders = document.querySelectorAll('[data-toggle="inv-step"]');
    stepHeaders.forEach(header => {
      header.addEventListener('click', () => this._toggleInvStep(header));
      header.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          this._toggleInvStep(header);
        }
      });
    });
  }

  _toggleInvStep(header) {
    const step = header.closest('.inv-step');
    if (!step) return;

    const detail = step.querySelector('.inv-step__detail');
    const chevron = header.querySelector('.inv-step__chevron');
    if (!detail) return;

    const isOpen = detail.classList.contains('inv-step__detail--open');

    if (isOpen) {
      detail.classList.remove('inv-step__detail--open');
      header.setAttribute('aria-expanded', 'false');
      if (chevron) chevron.classList.remove('inv-step__chevron--open');
    } else {
      detail.classList.add('inv-step__detail--open');
      header.setAttribute('aria-expanded', 'true');
      if (chevron) chevron.classList.add('inv-step__chevron--open');
    }
  }

  // ---------------------------------------------------------------
  // Tool detail expand/collapse (Analysis Health)
  // ---------------------------------------------------------------

  setupToolDetailToggles() {
    const toggles = document.querySelectorAll('[data-toggle="tool-detail"]');
    toggles.forEach(header => {
      header.addEventListener('click', () => this._toggleToolDetail(header));
      header.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          this._toggleToolDetail(header);
        }
      });
    });
  }

  _toggleToolDetail(header) {
    const item = header.closest('.tool-result-item');
    if (!item) return;

    const body = item.querySelector('.tool-detail-body');
    const chevron = header.querySelector('.tool-detail-chevron');
    if (!body) return;

    const isOpen = body.style.display !== 'none';

    if (isOpen) {
      body.style.display = 'none';
      header.setAttribute('aria-expanded', 'false');
      if (chevron) chevron.style.transform = '';
    } else {
      body.style.display = 'block';
      header.setAttribute('aria-expanded', 'true');
      if (chevron) chevron.style.transform = 'rotate(90deg)';
    }
  }

  // ---------------------------------------------------------------
  // Copy Analysis to clipboard
  // ---------------------------------------------------------------

  setupCopyAnalysis() {
    const copyBtn = document.getElementById('copy-analysis-btn');
    if (!copyBtn) return;

    const originalLabel = copyBtn.textContent;

    copyBtn.addEventListener('click', async () => {
      const briefText = document.querySelector('[data-testid="executive-brief-text"]');
      if (!briefText) return;

      try {
        await navigator.clipboard.writeText(briefText.textContent.trim());
        copyBtn.textContent = '\u2713 Copied';
        copyBtn.classList.add('btn-success');
        setTimeout(() => {
          copyBtn.textContent = originalLabel;
          copyBtn.classList.remove('btn-success');
        }, 2000);
      } catch (err) {
        // Fallback for non-HTTPS contexts
        const textarea = document.createElement('textarea');
        textarea.value = briefText.textContent.trim();
        textarea.style.position = 'fixed';
        textarea.style.opacity = '0';
        document.body.appendChild(textarea);
        textarea.select();
        document.execCommand('copy');
        document.body.removeChild(textarea);

        copyBtn.textContent = '\u2713 Copied';
        setTimeout(() => { copyBtn.textContent = originalLabel; }, 2000);
      }
    });
  }

  // ---------------------------------------------------------------
  // IOC copy-to-clipboard
  // ---------------------------------------------------------------

  setupIOCCopy() {
    const iocValues = document.querySelectorAll('[data-testid="ioc-value"]');
    iocValues.forEach(ioc => {
      ioc.addEventListener('click', () => this._copyIOC(ioc));
      ioc.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          this._copyIOC(ioc);
        }
      });
    });
  }

  _copyIOC(element) {
    const text = element.textContent.trim();
    if (!text) return;

    navigator.clipboard.writeText(text).then(() => {
      // Visual feedback
      const originalBg = element.style.background;
      element.style.background = 'var(--color-accent-glow)';
      element.style.outline = '1px solid var(--color-accent)';

      setTimeout(() => {
        element.style.background = originalBg;
        element.style.outline = '';
      }, 400);

      this._toast('Copied: ' + (text.length > 40 ? text.substring(0, 40) + '...' : text));
    }).catch(() => {
      this._toast('Copy failed -- use HTTPS for clipboard access');
    });
  }

  // ---------------------------------------------------------------
  // Analyst feedback form
  // ---------------------------------------------------------------

  setupFeedbackForm() {
    const buttons = document.querySelectorAll('[data-feedback]');
    const submitBtn = document.getElementById('feedback-submit-btn');
    const overrideRow = document.getElementById('feedback-override-row');
    const overrideSelect = document.getElementById('feedback-override-select');

    if (!buttons.length || !submitBtn) return;

    buttons.forEach(btn => {
      btn.addEventListener('click', () => {
        const feedbackType = btn.dataset.feedback;

        // Update active state on all buttons
        buttons.forEach(b => {
          b.classList.remove('feedback-btn--active');
          b.setAttribute('aria-pressed', 'false');
        });
        btn.classList.add('feedback-btn--active');
        btn.setAttribute('aria-pressed', 'true');

        this.feedbackState.type = feedbackType;

        // Show/hide override row
        if (overrideRow) {
          if (feedbackType === 'override') {
            overrideRow.classList.add('feedback-override-row--visible');
          } else {
            overrideRow.classList.remove('feedback-override-row--visible');
            this.feedbackState.overrideValue = null;
          }
        }

        // Enable submit for agree/disagree, require selection for override
        if (feedbackType === 'override') {
          submitBtn.disabled = !overrideSelect || !overrideSelect.value;
        } else {
          submitBtn.disabled = false;
        }
      });
    });

    // Override select change
    if (overrideSelect) {
      overrideSelect.addEventListener('change', () => {
        this.feedbackState.overrideValue = overrideSelect.value;
        if (submitBtn && this.feedbackState.type === 'override') {
          submitBtn.disabled = !overrideSelect.value;
        }
      });
    }

    // Submit handler
    if (submitBtn) {
      submitBtn.addEventListener('click', () => this._submitFeedback(submitBtn));
    }
  }

  async _submitFeedback(submitBtn) {
    if (submitBtn.disabled) return;

    const caseNumber = submitBtn.dataset.case;
    if (!caseNumber) {
      this._toast('Error: could not determine case number');
      return;
    }

    const statusEl = document.getElementById('feedback-status');

    // Validate state
    if (!this.feedbackState.type) {
      this._setFeedbackStatus(statusEl, 'Please select a feedback option first.', 'error');
      return;
    }

    if (this.feedbackState.type === 'override' && !this.feedbackState.overrideValue) {
      this._setFeedbackStatus(statusEl, 'Please select the correct verdict type.', 'error');
      return;
    }

    // Disable button during submission
    submitBtn.disabled = true;
    const originalText = submitBtn.textContent;
    submitBtn.textContent = 'Submitting...';
    this._setFeedbackStatus(statusEl, '', '');

    const payload = {
      case_number: caseNumber,
      feedback_type: this.feedbackState.type,
      verdict_correct: this.feedbackState.type === 'agree'
    };

    if (this.feedbackState.type === 'override' && this.feedbackState.overrideValue) {
      payload.override_verdict = this.feedbackState.overrideValue;
    }

    try {
      const resp = await fetch('/api/feedback', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });

      if (!resp.ok) {
        let errorMsg;
        if (resp.status === 429) {
          errorMsg = 'Too many requests. Please wait.';
        } else if (resp.status >= 500) {
          errorMsg = 'Server error. Please try again.';
        } else {
          errorMsg = 'Submission failed (error ' + resp.status + ')';
        }
        throw new Error(errorMsg);
      }

      this._setFeedbackStatus(statusEl, 'Feedback submitted successfully. Thank you!', 'success');
      submitBtn.textContent = 'Submitted';
      this._toast('Feedback submitted');

      // Disable all feedback controls after successful submission
      document.querySelectorAll('[data-feedback]').forEach(b => {
        b.disabled = true;
        b.style.opacity = '0.5';
        b.style.pointerEvents = 'none';
      });
      const overrideSelect = document.getElementById('feedback-override-select');
      if (overrideSelect) overrideSelect.disabled = true;

    } catch (err) {
      this._setFeedbackStatus(statusEl, err.message || 'Submission failed.', 'error');
      submitBtn.disabled = false;
      submitBtn.textContent = originalText;
    }
  }

  _setFeedbackStatus(el, message, type) {
    if (!el) return;
    el.textContent = message;
    el.className = 'feedback-status';
    if (type === 'success') el.classList.add('feedback-status--success');
    if (type === 'error') el.classList.add('feedback-status--error');
  }

  // ---------------------------------------------------------------
  // Toast helper — delegates to ticket-detail.js showToast
  // ---------------------------------------------------------------

  _toast(message, duration) {
    if (typeof showToast === 'function') {
      showToast(message, duration);
    } else if (window.ticketDetail && typeof window.ticketDetail.showToast === 'function') {
      window.ticketDetail.showToast(message, duration);
    } else {
      // Minimal fallback
      const toast = document.createElement('div');
      toast.className = 'toast-notification';
      toast.textContent = message;
      toast.style.cssText = 'position:fixed;bottom:2rem;right:2rem;background:#1a2332;color:#e8edf3;padding:1rem 1.5rem;border-radius:8px;border:1px solid #2a3a4a;box-shadow:0 8px 24px rgba(0,0,0,0.5);z-index:1000;font-size:14px;font-weight:500;max-width:400px;';
      document.body.appendChild(toast);
      setTimeout(() => toast.remove(), duration || 3000);
    }
  }
}

// ═══════════════════════════════════════════════════════════════════
// Initialize on DOM ready
// ═══════════════════════════════════════════════════════════════════

document.addEventListener('DOMContentLoaded', () => {
  window.ticketDetailV2 = new TicketDetailV2();
});

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { TicketDetailV2 };
}
