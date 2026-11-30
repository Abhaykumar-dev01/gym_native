(function () {
  const API_BASE_URL = 'http://localhost:3000/api';

  const WORKSPACE_ROUTES = {
    member: '../member_dashboard.html',
    owner: '../owner_dashboard.html',
    staff: '../staff_dashboard.html',
    kiosk: '../kisok_attendance.html'
  };

  class PulseFitAuthController {
    constructor() {
      this.isSubmitting = false;

      this.form = document.querySelector('form');
      this.emailInput =
        document.querySelector('input[type="email"]') ||
        document.querySelector('input[name*="email" i]') ||
        document.querySelector('input[placeholder*="email" i]');
      this.passwordInput =
        document.querySelector('input[type="password"]') ||
        document.querySelector('input[name*="password" i]');

      this.signInBtn = Array.from(document.querySelectorAll('button, a, [role="button"]')).find((el) =>
        el.textContent.replace(/\s+/g, ' ').trim().toLowerCase().includes('sign in')
      );

      this.hideSecondaryWorkspaceButtons();
      this.bindEvents();
      this.checkExistingSession();
    }

    hideSecondaryWorkspaceButtons() {
      // Hide "Owner console", "Reception kiosk", and "or choose your workspace" so only 1 sign-in button remains
      document.querySelectorAll('button, a, p, span, div').forEach((el) => {
        const txt = el.textContent.replace(/\s+/g, ' ').trim().toLowerCase();
        if (txt === 'owner console' || txt === 'reception kiosk') {
          el.style.display = 'none';
        }
        if (el.children.length === 0 && txt === 'or choose your workspace') {
          if (el.parentElement) el.parentElement.style.display = 'none';
        }
      });
    }

    resolveRouteForUser(user) {
      if (!user) return WORKSPACE_ROUTES.member;
      if (user.userType === 'member') return WORKSPACE_ROUTES.member;
      if (user.role === 'kiosk_terminal') return WORKSPACE_ROUTES.kiosk;
      if (user.permissions && user.permissions.can_view_analytics === true) {
        return WORKSPACE_ROUTES.owner;
      }
      return WORKSPACE_ROUTES.staff;
    }

    bindEvents() {
      const handleSingleSignIn = async (e) => {
        if (e) e.preventDefault();
        await this.authenticate();
      };

      if (this.form) {
        this.form.addEventListener('submit', handleSingleSignIn);
      }
      if (this.signInBtn) {
        this.signInBtn.addEventListener('click', handleSingleSignIn);
      }
    }


    async postLogin(email, password, userType = null) {
      const response = await fetch(API_BASE_URL + '/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({ email, password, userType })
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Authentication failed.');
      return data.user;
    }

    async authenticate() {
      if (this.isSubmitting) return;

      const email = this.emailInput ? this.emailInput.value.trim() : '';
      const password = this.passwordInput ? this.passwordInput.value : '';

      if (!email || !password) {
        this.showMessage('Please enter both your email address and password.', true);
        return;
      }

      this.isSubmitting = true;
      const originalText = this.signInBtn ? this.signInBtn.textContent : '';
      if (this.signInBtn) {
        this.signInBtn.disabled = true;
        this.signInBtn.textContent = 'Signing in...';
      }

      try {
        const user = await this.postLogin(email, password, null);
        const targetUrl = this.resolveRouteForUser(user);
        sessionStorage.setItem('pulsefit_user', JSON.stringify(user));
        this.showMessage('Signed in! Redirecting...', false);
        window.location.href = targetUrl;
      } catch (err) {
        console.error('[Auth Error]', err);
        this.showMessage(err.message, true);
      } finally {
        this.isSubmitting = false;
        if (this.signInBtn) {
          this.signInBtn.disabled = false;
          this.signInBtn.textContent = originalText;
        }
      }
    }

    async checkExistingSession() {
      try {
        const res = await fetch(API_BASE_URL + '/auth/me', {
          credentials: 'include'
        });
        if (res.ok) {
          const { user } = await res.json();
          if (user) {
            window.location.replace(this.resolveRouteForUser(user));
          }
        }
      } catch {}
    }

    showMessage(text, isError = false) {
      let banner = document.getElementById('auth-status-banner');
      if (!banner) {
        banner = document.createElement('div');
        banner.id = 'auth-status-banner';
        banner.style.marginTop = '12px';
        banner.style.padding = '10px 12px';
        banner.style.borderRadius = '8px';
        banner.style.fontSize = '14px';
        banner.style.fontWeight = '500';

        if (this.form) {
          this.form.appendChild(banner);
        } else if (this.signInBtn && this.signInBtn.parentElement) {
          this.signInBtn.parentElement.appendChild(banner);
        } else {
          document.body.appendChild(banner);
        }
      }

      banner.textContent = text;
      banner.style.backgroundColor = isError ? '#fee2e2' : '#dcfce7';
      banner.style.color = isError ? '#991b1b' : '#166534';
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => new PulseFitAuthController());
  } else {
    new PulseFitAuthController();
  }
})();
