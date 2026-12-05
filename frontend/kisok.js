/**
 * ============================================================================
 * PULSEFIT KIOSK FRONTEND — HTML ID & CONTROLS REFERENCE
 * ============================================================================
 * 1. DISPLAY, EYE MASK & MODE TOGGLE:
 *    - id="kiosk-branch-subtitle"    -> Subtitle ("Downtown Club · Reception")
 *    - id="kiosk_member_id_display"  -> ID/Phone readout (or #kiosk_id_display)
 *    - id="kiosk-mask-toggle"        -> Auto-wired eye button (masks/unmasks digits)
 *    - id="kiosk-mode-toggle"        -> Auto-injected "Member ID | Phone" toggle button
 *
 * 2. KEYPAD & CONTROL BUTTONS:
 *    - id="kiosk_key_0" .. "kiosk_key_9" -> Digit buttons 0–9
 *    - id="kiosk_key_clear"          -> "Clear" button
 *    - id="kiosk-key-backspace"      -> Backspace ("←") button
 *    - id="kiosk-btn-submit"         -> "Mark attendance" button
 *    - id="kiosk_control_btn"        -> Top-right alert icon button
 *
 * 3. NAVIGATION & BOTTOM ACTION BUTTONS:
 *    - id="kiosk-btn-staff-signin"   -> "Staff sign in"
 *    - id="kiosk-btn-sign-out"      -> "Sign out" (signs out, then login)
 *    - id="kiosk-tab-checkin"        -> "Check-in"
 *    - id="kiosk-tab-visits"         -> "Today's visits"
 *    - id="kiosk-tab-help"           -> "Member help"
 *    - id="kiosk-btn-desk-tools"     -> "Open desk tools"
 *    - id="kiosk-btn-guide"          -> "View check-in guide"
 *    - id="kiosk-btn-visitor-pass"   -> "Print visitor pass"
 * ============================================================================
 */
(function () {
  // API access is via window.PulseFit (supabase-client.js) - no local base URL.

  class PulseFitKiosk {
    constructor() {
      this.memberDigits = '';
      this.inputMode = 'member_id'; // 'member_id' | 'phone'
      this.isMasked = false;
      this.kioskData = null;
      // H12: the QR token currently displayed on screen. qr-checkin
      // requires it. The QR is STATIC (owner decision 2026-12-01) —
      // fetched once on load, the same token every time.
      this.currentQrToken = null;
      this.init();
    }

    async init() {
      this.injectModeToggle();
      this.setupEyeToggle();
      this.bindAllEvents();
      await this.loadLiveSummary();
      this.loadQrCode();
    }

    async loadLiveSummary() {
      try {
        // Anonymous: the kiosk has no sign-in; q_kiosk_live is called with
        // the anon key only (no Authorization header).
        this.kioskData = await window.PulseFit.kioskLive();

        const branchEl = document.getElementById('kiosk-branch-subtitle');
        if (branchEl && this.kioskData.branch && this.kioskData.branch.name) {
          branchEl.textContent = `${this.kioskData.branch.name} · Reception`;
        }
      } catch (err) {
        console.error('[Kiosk] Live summary error:', err);
      }
    }

    // Static entrance QR (owner decision 2026-12-01): the kiosk fetches
    // the branch payload ONCE on load and displays it — no rotation, no
    // refresh timer, the token never expires. The same QR can be printed
    // and stuck on the wall. If the fetch fails, the QR section stays
    // hidden and the keypad keeps working.
    async loadQrCode() {
      const section = document.getElementById('kiosk-qr-section');
      const target = document.getElementById('kiosk-qr-code');
      if (!section || !target || !this.kioskData?.branch?._id) return;
      try {
        // Anonymous (apikey only, no Authorization header).
        const data = await window.PulseFit.qrPayload(this.kioskData.branch._id);
        if (!data.qr_json || typeof QRCode === 'undefined') return;
        // H12: keep the displayed QR's token for keypad check-ins — the
        // qr-checkin function requires {qr_token} with every check-in.
        // qr_json is the JSON string the member app also scans, e.g.
        // {"qr_token": "...", ...}.
        try {
          const parsed = typeof data.qr_json === 'string' ? JSON.parse(data.qr_json) : data.qr_json;
          this.currentQrToken = (parsed && parsed.qr_token) || null;
        } catch (e) {
          this.currentQrToken = null;
        }
        target.innerHTML = '';
        new QRCode(target, {
          text: data.qr_json,
          width: 180,
          height: 180,
          correctLevel: QRCode.CorrectLevel.M
        });
        section.style.display = '';
      } catch (err) {
        console.error('[Kiosk] QR load failed:', err);
        this.currentQrToken = null;
        section.style.display = 'none';
      }
    }

    getIdDisplay() {
      return (
        document.getElementById('kiosk_member_id_display') ||
        document.getElementById('kiosk_id_display')
      );
    }

    setupEyeToggle() {
      const idDisplay = this.getIdDisplay();
      const displayBox = idDisplay ? idDisplay.parentElement : null;
      if (!displayBox || document.getElementById('kiosk-mask-toggle')) return;

      const lockIcon = displayBox.querySelector('iconify-icon');
      const eyeBtn = document.createElement('button');
      eyeBtn.type = 'button';
      eyeBtn.id = 'kiosk-mask-toggle';
      eyeBtn.title = 'Mask / Unmask input';
      eyeBtn.setAttribute('aria-label', 'Mask or unmask input');
      eyeBtn.className =
        'flex h-9 w-9 items-center justify-center rounded-lg text-muted-foreground transition hover:bg-secondary hover:text-foreground';
      eyeBtn.innerHTML = '<iconify-icon icon="lucide:eye" class="text-2xl"></iconify-icon>';

      if (lockIcon) {
        lockIcon.replaceWith(eyeBtn);
      } else {
        displayBox.appendChild(eyeBtn);
      }
    }

    toggleMask() {
      this.isMasked = !this.isMasked;
      const eyeBtn = document.getElementById('kiosk-mask-toggle');
      if (eyeBtn) {
        eyeBtn.innerHTML = `<iconify-icon icon="${
          this.isMasked ? 'lucide:eye-off' : 'lucide:eye'
        }" class="text-2xl"></iconify-icon>`;
      }
      this.updateDisplay();
    }

    injectModeToggle() {
      if (document.getElementById('kiosk-mode-toggle')) return;
      const idDisplay = this.getIdDisplay();
      const displayBox = idDisplay ? idDisplay.parentElement : null;
      if (!displayBox || !displayBox.parentElement) return;

      const wrapper = document.createElement('div');
      wrapper.className = 'mt-5 flex items-center justify-between gap-2';
      wrapper.innerHTML = [
        '<span id="kiosk-mode-hint" class="text-xs font-medium text-muted-foreground">Using Member ID</span>',
        '<button type="button" id="kiosk-mode-toggle" class="inline-flex items-center gap-1.5 rounded-lg border border-border bg-secondary px-3 py-1.5 text-xs font-semibold text-secondary-foreground transition hover:bg-accent">',
        'Switch to Phone Number',
        '</button>'
      ].join('');

      displayBox.parentElement.insertBefore(wrapper, displayBox);
      displayBox.classList.remove('mt-7');
      displayBox.classList.add('mt-2');
    }

    toggleInputMode() {
      this.inputMode = this.inputMode === 'member_id' ? 'phone' : 'member_id';
      this.memberDigits = '';

      const isPhone = this.inputMode === 'phone';
      const toggleBtn = document.getElementById('kiosk-mode-toggle');
      const hintEl = document.getElementById('kiosk-mode-hint');
      const headingEl = document.querySelector('h2');

      if (toggleBtn) {
        toggleBtn.textContent = isPhone ? 'Switch to Member ID' : 'Switch to Phone Number';
      }
      if (hintEl) {
        hintEl.textContent = isPhone ? 'Using 10-digit Mobile Number' : 'Using Member ID';
      }
      if (
        headingEl &&
        (headingEl.textContent.includes('Enter your ID') ||
          headingEl.textContent.includes('Enter your Phone'))
      ) {
        headingEl.textContent = isPhone ? 'Enter your Phone' : 'Enter your ID';
      }

      this.updateDisplay();
    }

    updateDisplay() {
      const idDisplay = this.getIdDisplay();
      if (!idDisplay) return;

      const isPhone = this.inputMode === 'phone';
      if (this.memberDigits.length === 0) {
        idDisplay.textContent = isPhone ? '••••••••••' : '••••••';
        idDisplay.classList.add('text-muted-foreground');
        return;
      }

      idDisplay.classList.remove('text-muted-foreground');
      const visibleDigits = this.isMasked
        ? '•'.repeat(this.memberDigits.length)
        : this.memberDigits;

      idDisplay.textContent = isPhone ? visibleDigits : `MEM-${visibleDigits}`;
    }

    appendDigit(digit) {
      const maxLen = this.inputMode === 'phone' ? 10 : 8;
      if (this.memberDigits.length < maxLen) {
        this.memberDigits += String(digit);
        this.updateDisplay();
      }
    }

    clearDigits() {
      this.memberDigits = '';
      this.updateDisplay();
    }

    backspace() {
      this.memberDigits = this.memberDigits.slice(0, -1);
      this.updateDisplay();
    }
    bindAllEvents() {
      document.addEventListener('click', (e) => {
        const btn = e.target.closest('button');
        if (!btn || !btn.id) return;

        const digitMatch = btn.id.match(/^kiosk_key_([0-9])$/);
        if (digitMatch) {
          this.appendDigit(digitMatch[1]);
          return;
        }

        switch (btn.id) {
          case 'kiosk-mask-toggle':
            this.toggleMask();
            break;
          case 'kiosk-mode-toggle':
            this.toggleInputMode();
            break;
          case 'kiosk_key_clear':
            this.clearDigits();
            break;
          case 'kiosk-key-backspace':
            this.backspace();
            break;
          case 'kiosk-btn-submit':
            this.submitCheckIn();
            break;
          case 'kiosk_control_btn':
            this.openHelpControlModal();
            break;
          case 'kiosk-tab-checkin':
            document.querySelector('.pf-kiosk-modal')?.remove();
            this.clearDigits();
            break;
          case 'kiosk-btn-staff-signin':
            window.location.assign('./index.html');
            break;
          case 'kiosk-btn-sign-out':
            // Sign out the kiosk session first, then go to login.
            // (Staff sign-in above only navigates; it leaves the
            // kiosk session behind, which is the redirect-loop bug.)
            window.PulseFit.signOut().catch(() => {}).finally(() => {
              try { sessionStorage.removeItem('pulsefit_user'); } catch (e) {}
              window.location.replace('./index.html');
            });
            break;
          case 'kiosk-btn-desk-tools':
            this.openDeskToolsModal();
            break;
          case 'kiosk-tab-visits':
            this.openTodaysVisitsModal();
            break;
          case 'kiosk-btn-visitor-pass':
            this.openVisitorPassModal();
            break;
          case 'kiosk-btn-guide':
            this.openGuideModal();
            break;
          case 'kiosk-tab-help':
            this.openMemberHelpModal();
            break;
        }
      });

      document.addEventListener('keydown', (e) => {
        if (document.querySelector('.pf-kiosk-modal')) return;
        if (/^[0-9]$/.test(e.key)) {
          this.appendDigit(e.key);
        } else if (e.key === 'Backspace') {
          this.backspace();
        } else if (e.key === 'Escape') {
          this.clearDigits();
        } else if (e.key === 'Enter' && this.memberDigits.length > 0) {
          this.submitCheckIn();
        }
      });
    }

    async submitCheckIn() {
      const isPhone = this.inputMode === 'phone';
      if (!this.memberDigits || (isPhone && this.memberDigits.length < 10)) {
        this.showBanner(
          isPhone
            ? 'Please enter your 10-digit phone number first.'
            : 'Please enter your 6-digit member number first.',
          'warning'
        );
        return;
      }

      const markBtn = document.getElementById('kiosk-btn-submit');
      const origHtml = markBtn ? markBtn.innerHTML : 'Mark attendance';
      // H12: qr-checkin requires the currently displayed QR token. If
      // no QR is on screen yet, do not call the API at all.
      if (!this.currentQrToken) {
        this.showBanner('QR not ready — please wait', 'warning');
        return;
      }
      if (markBtn) {
        markBtn.disabled = true;
        markBtn.textContent = isPhone ? 'Verifying Phone...' : 'Verifying ID...';
      }

      try {
        // Anonymous kiosk check-in ({auth: false} = apikey only, no
        // Authorization header). Contract (H12): {qr_token, member_code}
        // or {qr_token, phone} — the fields qr-checkin actually reads.
        // Never member_id (only a UUID is accepted there, and a member
        // code is not one) and never branch_id/activity_type.
        const payload = { qr_token: this.currentQrToken };
        if (isPhone) payload.phone = this.memberDigits;
        else payload.member_code = `MEM-${this.memberDigits}`;
        const data = await window.PulseFit.qrCheckin(payload, { auth: false });

        if (data.already_checked_in) {
          const timeStr = new Date(data.checkin_at).toLocaleTimeString([], {
            hour: '2-digit',
            minute: '2-digit'
          });
          this.showBanner(
            `Welcome back, ${data.member_name}! Already checked in today at ${timeStr}.`,
            'info'
          );
        } else {
          this.showBanner(
            `Attendance marked for ${data.member_name} (${data.member_code}) ✓`,
            'success'
          );
        }

        this.clearDigits();
        await this.loadLiveSummary();
      } catch (err) {
        this.showBanner(err.message, 'error');
      } finally {
        if (markBtn) {
          markBtn.disabled = false;
          markBtn.innerHTML = origHtml;
        }
      }
    }

    showBanner(message, type = 'success') {
      const card = Array.from(document.querySelectorAll('div')).find(
        (el) => el.textContent.includes('Already checked in?') && el.children.length <= 4
      );
      if (!card) return alert(message);

      const textEls = Array.from(card.querySelectorAll('p')).filter(
        (el) => el.textContent.trim().length > 0
      );

      if (textEls.at(0)) {
        textEls.at(0).textContent =
          type === 'error'
            ? 'Check-in declined'
            : type === 'warning'
            ? 'Input required'
            : type === 'info'
            ? 'Already checked in'
            : 'Check-in confirmed';
      }
      if (textEls.at(1)) {
        textEls.at(1).textContent = message;
      }

      clearTimeout(this._bannerTimer);
      this._bannerTimer = setTimeout(() => {
        if (textEls.at(0)) textEls.at(0).textContent = 'Already checked in?';
        if (textEls.at(1)) textEls.at(1).textContent = 'Ask the team for help if you need anything.';
      }, 6000);
    }
    openHelpControlModal() {
      this.openModal(
        'Kiosk Help & Check-In Options',
        `<p class="text-xs leading-relaxed text-foreground/90">
          Use your 6-digit Member Code (e.g., <strong>100001</strong> for <strong>MEM-100001</strong>) or tap <strong>Switch to Phone Number</strong> to check in using your registered 10-digit mobile number. Tap the eye icon to hide or show your digits on screen.
        </p>`
      );
    }

    async openDeskToolsModal() {
      await this.loadLiveSummary();
      const branchName = this.kioskData?.branch?.name || 'Reception';
      const count = this.kioskData?.today_count ?? 0;

      this.openModal(
        'Reception Desk Tools',
        `<div class="space-y-3 text-xs">
          <div class="rounded-lg border border-border bg-secondary/40 p-3">
            <p class="font-semibold">${branchName}</p>
            <p class="mt-1 text-muted-foreground">Total check-ins today: <strong>${count}</strong></p>
          </div>
          <button type="button" id="pf-desk-staff" class="w-full min-h-9 rounded-lg bg-primary px-3 font-semibold text-primary-foreground">
            Launch Staff Console
          </button>
        </div>`
      );

      document.getElementById('pf-desk-staff')?.addEventListener('click', () => {
        window.location.assign('./index.html');
      });
    }

    async openTodaysVisitsModal() {
      await this.loadLiveSummary();
      const logs = this.kioskData?.recent_checkins || [];
      const rows = logs.length
        ? logs
            .map(
              (l) =>
                `<div class="flex justify-between border-b border-border py-2 text-xs">
                  <span class="font-semibold">${l.member?.full_name || 'Member'} (${
                  l.member?.member_code || ''
                })</span>
                  <span class="text-muted-foreground">${new Date(
                    l.checkin_at
                  ).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</span>
                </div>`
            )
            .join('')
        : '<p class="text-xs text-muted-foreground">No check-ins recorded yet today.</p>';

      this.openModal(`Today's Visits (${this.kioskData?.today_count || 0})`, rows);
    }

    openVisitorPassModal() {
      this.openModal(
        'Redeem Guest / Visitor Pass',
        `<form id="pf-kiosk-guest-form" class="space-y-3">
          <p class="text-xs text-muted-foreground">Enter the member's issued guest pass code (e.g., GP-100001-XXXX).</p>
          <input type="text" name="pass_code" required placeholder="GP-100001-XXXX"
            class="w-full rounded-lg border border-input bg-background px-3 py-2 font-mono text-sm uppercase" />
          <button type="submit" class="w-full min-h-10 rounded-lg bg-primary px-4 text-sm font-semibold text-primary-foreground">
            Verify & Admit Guest
          </button>
        </form>`
      );

      document.getElementById('pf-kiosk-guest-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const code = new FormData(e.target).get('pass_code');
        try {
          // Anonymous; goes through the generic `command` function as
          // CMD_GUEST_CHECKIN (see supabase-client.js).
          const data = await window.PulseFit.guestCheckin(code);
          document.querySelector('.pf-kiosk-modal')?.remove();
          this.showBanner(
            `Guest pass verified! Welcome, ${data.guest_name} (${data.pass_code}) ✓`,
            'success'
          );
        } catch (err) {
          alert(err.message);
        }
      });
    }

    openGuideModal() {
      this.openModal(
        'Fast Check-In Guide',
        `<ol class="list-decimal space-y-2 pl-4 text-xs text-foreground/90">
          <li>Enter your 6-digit member number (e.g., <strong>100001</strong>) or tap <strong>Switch to Phone Number</strong> for mobile check-in.</li>
          <li>Use the eye icon in the display box to mask or unmask your digits for privacy.</li>
          <li>Tap <strong>Mark attendance</strong> to record your visit immediately.</li>
        </ol>`
      );
    }

    openMemberHelpModal() {
      this.openModal(
        'Member Assistance',
        `<p class="text-xs leading-relaxed text-foreground/90">
          Forgot your member number? Tap <strong>Switch to Phone Number</strong> to check in with your registered mobile number, or speak with our reception desk.
        </p>`
      );
    }

    openModal(title, bodyHtml) {
      document.querySelector('.pf-kiosk-modal')?.remove();
      const modal = document.createElement('div');
      modal.className =
        'pf-kiosk-modal fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs';
      modal.innerHTML = [
        '<div class="w-full max-w-sm rounded-2xl border border-border bg-card p-5 text-card-foreground shadow-xl">',
        '<div class="mb-3 flex items-center justify-between">',
        `<h3 class="text-base font-bold">${title}</h3>`,
        '<button type="button" class="pf-km-close rounded-lg px-2 py-1 text-sm text-muted-foreground hover:bg-secondary">✕</button>',
        '</div>',
        `<div class="max-h-72 overflow-y-auto">${bodyHtml}</div>`,
        '<div class="mt-4 flex justify-end">',
        '<button type="button" class="pf-km-close min-h-9 rounded-lg bg-primary px-4 text-xs font-semibold text-primary-foreground">OK</button>',
        '</div>',
        '</div>'
      ].join('');
      document.body.appendChild(modal);
      modal.querySelectorAll('.pf-km-close').forEach((b) =>
        b.addEventListener('click', () => modal.remove())
      );
      modal.addEventListener('click', (e) => {
        if (e.target === modal) modal.remove();
      });
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => new PulseFitKiosk());
  } else {
    new PulseFitKiosk();
  }
})();
