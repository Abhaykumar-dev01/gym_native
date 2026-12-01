(function () {
  // API access is via window.PulseFit (supabase-client.js) - no local base URL.
  //
  // Sign-in flow (C1 + H7):
  //   1. POST /functions/v1/login {email, password} (the login Edge
  //      Function, which enforces rate limiting + account lockout).
  //      The frontend NEVER calls client.auth.signInWithPassword()
  //      directly. The function returns {access_token, refresh_token,
  //      user, profile}; the tokens are handed to
  //      client.auth.setSession() and the flow then proceeds exactly as
  //      the old direct sign-in did (normalizeUser, sessionStorage
  //      pulsefit_user, redirect).
  //   2. If the returned profile has must_change_password === true, the
  //      user is NOT sent to a dashboard. Instead this page swaps the
  //      sign-in form for a change-password screen (new password +
  //      confirm, min 8 chars) that calls the login function's
  //      change-password action (POST /functions/v1/login
  //      {action:'change-password', new_password} with the session
  //      token); on success the user proceeds to their dashboard.
  //   3. The same flag is enforced on dashboard load: each dashboard's
  //      init fetches the profile (PulseFit.mustChangePassword()) and,
  //      if the flag is set, redirects back here with
  //      ?change_password=1, which makes this page show the
  //      change-password screen instead of redirecting to a dashboard
  //      (see checkExistingSession() — the ?change_password=1 branch
  //      must run before any redirect, or the user would loop).
  //   4. Errors from the login function: 429 -> "Too many attempts.
  //      Try again in X." (retry_after_ms when present); 403 locked ->
  //      the locked message with locked_until; 401 -> generic
  //      "Invalid email or password." (never distinguishes).
  //      N1: 403 for an expired registration OTP -> the backend's
  //      "Your login OTP has expired..." message, shown on the
  //      sign-in form (the user stays on the login page; the owner
  //      re-issues the OTP from the owner dashboard). 403
  //      password_change_required from a signed-in session (a stale
  //      session from before the flag was set) -> the
  //      change-password screen, never a dashboard (see
  //      checkExistingSession()).
  //
  // "Remember me" (L6): the checkbox is read at sign-in time and passed
  // to PulseFit.setRememberMe(); unchecked (default) keeps the session
  // tab-scoped, checked persists it. See supabase-client.js for why the
  // choice is enforced via the storage backend.
  //
  // "Forgot password?" — phone + date of birth, no email involved.
  // forgotPassword() opens a dialog (same card styling as the
  // change-password screen) with exactly two fields: phone number
  // (10 digits) and date of birth. Submitting calls
  // PulseFit.forgotPassword(phone, dateOfBirth) — POST
  // /functions/v1/login {action:'forgot-password', phone,
  // date_of_birth} — and on success the backend returns
  // {reset_token, expires_in_seconds}. The change-password screen is
  // then REUSED in reset-token mode (showChangePasswordScreen({mode:
  // 'reset', resetToken})) to set the new password via
  // PulseFit.resetPassword(token, newPassword) — POST
  // /functions/v1/login {action:'reset-password', token, new_password}.
  // On success the user is returned to the sign-in form (no session
  // exists in the reset flow, so there is no dashboard redirect).
  // A failed verification shows one generic message that never says
  // which field was wrong. The old email reset-link flow is gone
  // entirely.

  const WORKSPACE_ROUTES = {
    member: './member_dashboard.html',
    owner: './owner_dashboard.html',
    staff: './staff_dashboard.html',
    kiosk: './kisok_attendance.html'
  };

  class PulseFitAuthController {
    constructor() {
      this.isSubmitting = false;
      this.pendingUser = null;

      this.form = document.querySelector('form');
      this.emailInput =
        document.querySelector('input[type="email"]') ||
        document.querySelector('input[name*="email" i]') ||
        document.querySelector('input[placeholder*="email" i]');
      this.passwordInput =
        document.querySelector('input[type="password"]') ||
        document.querySelector('input[name*="password" i]');
      this.rememberCheckbox = document.querySelector('input[type="checkbox"]');

      this.signInBtn = Array.from(document.querySelectorAll('button, a, [role="button"]')).find((el) =>
        el.textContent.replace(/\s+/g, ' ').trim().toLowerCase().includes('sign in')
      );
      this.forgotBtn = Array.from(document.querySelectorAll('button, a, [role="button"]')).find((el) =>
        el.textContent.replace(/\s+/g, ' ').trim().toLowerCase() === 'forgot password?'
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
      // L19: the real kiosk role is 'kiosk' (roles are
      // owner/staff/member/kiosk); the old 'kiosk_terminal' check was
      // dead code and kiosk users fell through to the staff dashboard.
      if (user.role === 'kiosk' || user.userType === 'kiosk') return WORKSPACE_ROUTES.kiosk;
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
      if (this.forgotBtn) {
        this.forgotBtn.addEventListener('click', (e) => {
          e.preventDefault();
          this.forgotPassword();
        });
      }
    }

    // "Forgot password?" — phone + date of birth (no email). Opens a
    // dialog in the same card styling as the change-password screen.
    // A failed verification shows one generic message that never says
    // whether the phone or the date of birth was wrong.
    forgotPassword() {
      if (document.getElementById('pf-forgot-password')) return;
      if (document.getElementById('pf-change-password')) return;

      if (this.form) this.form.style.display = 'none';

      const panel = document.createElement('div');
      panel.id = 'pf-forgot-password';
      panel.innerHTML =
        '<p style="margin:0 0 4px;font-size:14px;font-weight:600;color:#2563eb;">Reset your password</p>' +
        '<h2 style="margin:0 0 8px;font-size:22px;font-weight:700;">Forgot your password?</h2>' +
        '<p style="margin:0 0 20px;font-size:14px;color:#63726a;">Enter the phone number on your membership and your date of birth. If they match, you can set a new password.</p>' +
        '<form id="pf-forgot-password-form" style="display:grid;gap:16px;">' +
        '<div><label style="display:block;margin-bottom:8px;font-size:14px;font-weight:500;">Phone number</label>' +
        '<input id="pf-forgot-phone" type="tel" inputmode="numeric" pattern="[0-9]{10}" maxlength="10" required placeholder="10-digit mobile number" autocomplete="tel" style="width:100%;border:1px solid #c9d8cf;border-radius:8px;padding:12px 16px;font-size:14px;outline:none;background:transparent;" /></div>' +
        '<div><label style="display:block;margin-bottom:8px;font-size:14px;font-weight:500;">Date of birth</label>' +
        '<input id="pf-forgot-dob" type="date" required style="width:100%;border:1px solid #c9d8cf;border-radius:8px;padding:12px 16px;font-size:14px;outline:none;background:transparent;" /></div>' +
        '<button type="submit" id="pf-forgot-password-btn" style="min-height:44px;width:100%;border:none;border-radius:8px;background:#2563eb;color:#ffffff;font-size:14px;font-weight:600;cursor:pointer;">Continue</button>' +
        '<button type="button" id="pf-forgot-password-cancel" style="min-height:44px;width:100%;border:1px solid #c9d8cf;border-radius:8px;background:transparent;color:#334155;font-size:14px;font-weight:600;cursor:pointer;">Back to sign in</button>' +
        '</form>';
      const anchor = this.form ? this.form.parentElement : null;
      if (anchor) anchor.appendChild(panel);
      else document.body.appendChild(panel);
      // If a status banner already exists inside the now-hidden sign-in
      // form (e.g. from an earlier failed attempt), move it into the
      // visible panel so later messages are actually seen.
      const oldBanner = document.getElementById('auth-status-banner');
      if (oldBanner && !panel.contains(oldBanner)) panel.appendChild(oldBanner);

      const closePanel = () => {
        panel.remove();
        if (this.form) this.form.style.display = '';
      };

      panel.querySelector('#pf-forgot-password-cancel').addEventListener('click', closePanel);

      panel.querySelector('#pf-forgot-password-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const phone = panel.querySelector('#pf-forgot-phone').value.replace(/\D/g, '');
        const dob = panel.querySelector('#pf-forgot-dob').value;
        if (phone.length !== 10) {
          this.showMessage('Enter your 10-digit phone number.', true);
          return;
        }
        if (!dob) {
          this.showMessage('Enter your date of birth.', true);
          return;
        }
        if (dob > new Date().toISOString().slice(0, 10)) {
          this.showMessage('Enter your date of birth.', true);
          return;
        }
        const btn = panel.querySelector('#pf-forgot-password-btn');
        btn.disabled = true;
        btn.textContent = 'Checking...';
        try {
          const res = await window.PulseFit.forgotPassword(phone, dob);
          // Hand the single-use reset token to the change-password
          // screen, reused in reset mode (no session, no redirect).
          closePanel();
          this.showChangePasswordScreen({
            mode: 'reset',
            resetToken: res.reset_token,
            expiresInSeconds: res.expires_in_seconds
          });
        } catch (err) {
          this.showMessage('Those details did not match our records. Please check them and try again.', true);
          btn.disabled = false;
          btn.textContent = 'Continue';
        }
      });
    }

    async postLogin(email, password, userType = null) {
      // Was POST /api/auth/login via client.auth.signInWithPassword();
      // now the login Edge Function (C1) via window.PulseFit.signIn().
      // userType is unused - the role comes from the user's metadata
      // (see supabase-client.js).
      return window.PulseFit.signIn(email, password);
    }

    // N1: true when sign-in was rejected because the registration
    // (login) OTP has expired. The backend contract names no error
    // code for this, only the 403 message ("Your login OTP has
    // expired..."), so match the code when present and fall back to
    // the message text. The code (err.code) is attached by the api()
    // wrapper in supabase-client.js.
    isOtpExpiredError(err) {
      if (!err) return false;
      if (err.code === 'otp_expired') return true;
      if (err.details && err.details.code === 'otp_expired') return true;
      const msg =
        (err.details && (err.details.message || err.details.error)) || err.message || '';
      return /otp/i.test(msg) && /expir/i.test(msg);
    }

    // C1 error mapping. err.status / err.details are attached by the
    // api() wrapper in supabase-client.js.
    loginErrorMessage(err) {
      if (err && err.status === 429) {
        const retryMs =
          err.details && typeof err.details.retry_after_ms === 'number'
            ? err.details.retry_after_ms
            : null;
        if (retryMs !== null) {
          const secs = Math.ceil(retryMs / 1000);
          const when = secs >= 60 ? Math.ceil(secs / 60) + ' minute(s)' : secs + ' second(s)';
          return 'Too many attempts. Try again in ' + when + '.';
        }
        return 'Too many attempts. Please try again later.';
      }
      if (err && err.status === 403) {
        // N1: expired registration OTP — show the backend's message
        // (it names the OTP explicitly), not the locked-account
        // message. The user stays on the sign-in form; the owner
        // re-issues a fresh OTP from the owner dashboard.
        if (this.isOtpExpiredError(err)) {
          const backendMsg =
            (err.details && (err.details.message || err.details.error)) || '';
          if (/otp/i.test(backendMsg) && /expir/i.test(backendMsg)) return backendMsg;
          return 'Your login OTP has expired. Ask your gym owner to re-issue a new login OTP.';
        }
        const lockedUntil = err.details && (err.details.locked_until || err.details.lockedUntil);
        if (lockedUntil) {
          return (
            'Your account is locked until ' +
            new Date(lockedUntil).toLocaleString() +
            '. Please try again after that time.'
          );
        }
        return 'Your account is locked. Please try again later.';
      }
      if (err && err.status === 401) {
        return 'Invalid email or password.';
      }
      return (err && err.message) || 'Sign-in failed. Please try again.';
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
        // L6: record the Remember-me choice before sign-in so the
        // session is stored with the matching backend.
        window.PulseFit.setRememberMe(this.rememberCheckbox ? this.rememberCheckbox.checked : false);
        const user = await this.postLogin(email, password, null);
        // H7: forced password change — do not go to any dashboard.
        if (user && user.mustChangePassword) {
          this.pendingUser = user;
          this.showChangePasswordScreen();
          return;
        }
        this.proceedToDashboard(user);
      } catch (err) {
        this.showMessage(this.loginErrorMessage(err), true);
      } finally {
        this.isSubmitting = false;
        if (this.signInBtn) {
          this.signInBtn.disabled = false;
          this.signInBtn.textContent = originalText;
        }
      }
    }

    proceedToDashboard(user) {
      const targetUrl = this.resolveRouteForUser(user);
      sessionStorage.setItem('pulsefit_user', JSON.stringify(user));
      this.showMessage('Signed in! Redirecting...', false);
      window.location.href = targetUrl;
    }

    // H7 change-password screen. Reuses the login page's own styling
    // (same card, same input/border treatment, same banner colours as
    // showMessage). Shown after sign-in when must_change_password is
    // set, and when landing here with ?change_password=1 from a
    // dashboard. On success the flag is cleared server-side and the
    // user proceeds to their dashboard.
    //
    // Reset mode — showChangePasswordScreen({mode: 'reset',
    // resetToken, expiresInSeconds}): the SAME screen, reused for the
    // phone + DOB forgot-password flow (no session, no signed-in user).
    // Submit calls PulseFit.resetPassword(token, newPassword) instead
    // of changePassword(), and on success the user is returned to the
    // sign-in form with "Password updated. Please sign in with your new
    // password." — there is deliberately NO dashboard redirect here.
    showChangePasswordScreen(options) {
      if (document.getElementById('pf-change-password')) return;

      const isReset = !!(options && options.mode === 'reset');
      const resetToken = options && options.resetToken;
      const expiresInSeconds =
        options && typeof options.expires_in_seconds === 'number'
          ? options.expires_in_seconds
          : options && typeof options.expiresInSeconds === 'number'
            ? options.expiresInSeconds
            : null;
      if (isReset && !resetToken) {
        this.showMessage('Something went wrong. Please try "Forgot password?" again.', true);
        return;
      }

      if (this.form) this.form.style.display = 'none';
      const signInWrap = this.signInBtn ? this.signInBtn.parentElement : null;

      const validityNote =
        isReset && expiresInSeconds
          ? ' This reset is valid for ' +
            (expiresInSeconds >= 60
              ? Math.ceil(expiresInSeconds / 60) + ' minute(s)'
              : expiresInSeconds + ' second(s)') +
            '.'
          : '';
      const panel = document.createElement('div');
      panel.id = 'pf-change-password';
      panel.innerHTML =
        '<p style="margin:0 0 4px;font-size:14px;font-weight:600;color:#2563eb;">' +
        (isReset ? 'Password reset' : 'Password change required') +
        '</p>' +
        '<h2 style="margin:0 0 8px;font-size:22px;font-weight:700;">Set a new password</h2>' +
        '<p style="margin:0 0 20px;font-size:14px;color:#63726a;">' +
        (isReset
          ? 'Choose a new password (at least 8 characters). You will sign in with it afterwards.' + validityNote
          : 'Your account was created with a temporary password. Choose a new password (at least 8 characters) to continue.') +
        '</p>' +
        '<form id="pf-change-password-form" style="display:grid;gap:16px;">' +
        '<div><label style="display:block;margin-bottom:8px;font-size:14px;font-weight:500;">New password</label>' +
        '<input id="pf-new-password" type="password" minlength="8" required placeholder="At least 8 characters" autocomplete="new-password" style="width:100%;border:1px solid #c9d8cf;border-radius:8px;padding:12px 16px;font-size:14px;outline:none;background:transparent;" /></div>' +
        '<div><label style="display:block;margin-bottom:8px;font-size:14px;font-weight:500;">Confirm new password</label>' +
        '<input id="pf-confirm-password" type="password" minlength="8" required placeholder="Repeat your new password" autocomplete="new-password" style="width:100%;border:1px solid #c9d8cf;border-radius:8px;padding:12px 16px;font-size:14px;outline:none;background:transparent;" /></div>' +
        '<button type="submit" id="pf-change-password-btn" style="min-height:44px;width:100%;border:none;border-radius:8px;background:#2563eb;color:#ffffff;font-size:14px;font-weight:600;cursor:pointer;">Save new password</button>' +
        '</form>';
      const anchor = this.form ? this.form.parentElement : signInWrap;
      if (anchor) anchor.appendChild(panel);
      else document.body.appendChild(panel);
      // If a status banner already exists inside the now-hidden sign-in
      // form (e.g. from an earlier failed attempt), move it into the
      // visible panel so later messages are actually seen.
      const oldBanner = document.getElementById('auth-status-banner');
      if (oldBanner && !panel.contains(oldBanner)) panel.appendChild(oldBanner);

      panel.querySelector('#pf-change-password-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const newPw = panel.querySelector('#pf-new-password').value;
        const confirmPw = panel.querySelector('#pf-confirm-password').value;
        if (!newPw || newPw.length < 8) {
          this.showMessage('Your new password must be at least 8 characters.', true);
          return;
        }
        if (newPw !== confirmPw) {
          this.showMessage('The two passwords do not match.', true);
          return;
        }
        const btn = panel.querySelector('#pf-change-password-btn');
        btn.disabled = true;
        btn.textContent = 'Saving...';
        try {
          if (isReset) {
            // Reset flow: no session exists, so exchange the single-use
            // token for the new password, then return to sign-in —
            // never redirect to a dashboard from here.
            await window.PulseFit.resetPassword(resetToken, newPw);
            panel.remove();
            if (this.form) this.form.style.display = '';
            if (this.passwordInput) this.passwordInput.value = '';
            this.showMessage('Password updated. Please sign in with your new password.', false);
            return;
          }
          await window.PulseFit.changePassword(newPw);
          this.showMessage('Password updated. Redirecting...', false);
          // The flag is cleared server-side; the pending user (or the
          // current session user) now proceeds to their dashboard.
          const user = this.pendingUser || (await window.PulseFit.currentUser());
          if (!user) {
            this.showMessage('Password updated, but your session could not be read. Please sign in again.', true);
            btn.disabled = false;
            btn.textContent = 'Save new password';
            return;
          }
          this.proceedToDashboard(user);
        } catch (err) {
          this.showMessage(
            isReset
              ? 'Could not reset your password. The reset may have expired — please try "Forgot password?" again.'
              : (err && err.message) || 'Could not change password. Please try again.',
            true
          );
          btn.disabled = false;
          btn.textContent = 'Save new password';
        }
      });
    }

    async checkExistingSession() {
      try {
        const params = new URLSearchParams(window.location.search);
        const user = await window.PulseFit.currentUser();
        if (!user) return;
        // H7: a dashboard sent the user back here to change a temporary
        // password — show that screen, never redirect to a dashboard
        // (redirecting would loop: the dashboard would send them back).
        if (params.get('change_password') === '1') {
          this.pendingUser = user;
          this.showChangePasswordScreen();
          return;
        }
        // H7: also enforce on a plain revisit — a signed-in user whose
        // flag is still set must change the password before any dashboard.
        // N1: the profiles read itself can fail with 403
        // password_change_required when the flag was set after this
        // session started (a stale session) — route to the
        // change-password screen, never to a dashboard.
        let mustChange = false;
        try {
          mustChange = await window.PulseFit.mustChangePassword();
        } catch (err) {
          if (window.PulseFit.isPasswordChangeRequired(err)) {
            this.pendingUser = user;
            this.showChangePasswordScreen();
            return;
          }
          throw err;
        }
        if (mustChange) {
          this.pendingUser = user;
          this.showChangePasswordScreen();
          return;
        }
        window.location.replace(this.resolveRouteForUser(user));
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

        // On the change-password / forgot-password screen the sign-in
        // form is hidden, so the banner must live inside the visible
        // panel instead.
        const changePanel = document.getElementById('pf-change-password');
        const forgotPanel = document.getElementById('pf-forgot-password');
        if (changePanel) {
          changePanel.appendChild(banner);
        } else if (forgotPanel) {
          forgotPanel.appendChild(banner);
        } else if (this.form) {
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
