/**
 * ============================================================================
 * PULSEFIT STAFF OPERATIONS CONTROLLER (staff_dashboard.js)
 * ============================================================================
 * Self-contained inline-styled modals (immune to missing Tailwind classes) +
 * CQRS & REST data hydration matching PulseFitOwnerDashboard:
 *
 * 1. AUTH & ROLE GUARD:
 *    - Enforces active session via GET /api/auth/me (userType === 'staff').
 *
 * 2. NAVIGATION & PANEL SWITCHING:
 *    - Tabs: "Overview", "Members", "Classes", "Notices"
 *
 * 3. LIVE DATA HYDRATION:
 *    - Header greeting ("Good morning, Alex") & live branch/date subtitle
 *    - KPI Cards ("Visits today", etc.)
 *    - "Today's member activity" table
 *
 * 4. INTERACTIVE MODALS (Inline-styled forms, selects, inputs & buttons):
 *    - "Scan member"          -> Front-desk check-in modal (POST /api/kiosk/checkin)
 *    - "Review" / "Open profile" -> Member Support & Follow-up modal
 *    - "Find member"          -> Live Member Directory search modal
 *    - "Open roster" / "Manage check-ins" -> Event/Class attendance roster modal
 *    - "View offer details"   -> Guest Pass campaign details modal
 *    - "+ Draft notice"       -> Create Maintenance Notice modal (CMD_CREATE_NOTICE)
 *    - "Preview notice"       -> Live notice preview modal
 *    - "Copy notice link"     -> Copies shareable notice URL to clipboard
 *    - "End shift"            -> Logs out (POST /api/auth/logout -> /index.html)
 * ============================================================================
 */
(function () {
  const MODAL_STYLES = {
    backdrop:
      'position:fixed;inset:0;background:rgba(15,23,42,0.62);display:flex;align-items:center;justify-content:center;z-index:9999;padding:16px;overflow-y:auto;',
    card:
      'background:#ffffff;color:#0f172a;border-radius:14px;max-width:460px;width:100%;max-height:90vh;overflow-y:auto;padding:24px;box-shadow:0 25px 50px -12px rgba(0,0,0,0.28);position:relative;font-family:inherit;',
    header:
      'display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;border-bottom:1px solid #e2e8f0;padding-bottom:12px;',
    title: 'font-size:18px;font-weight:700;margin:0;color:#0f172a;',
    closeBtn:
      'background:#f1f5f9;color:#0f172a;border:none;border-radius:8px;width:32px;height:32px;font-size:20px;line-height:1;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;',
    form: 'display:grid;gap:12px;',
    label: 'display:block;font-size:13px;font-weight:600;color:#334155;',
    input:
      'display:block;width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;margin-top:4px;font-size:14px;background-color:#ffffff;color:#0f172a;appearance:auto;',
    btnRow: 'display:flex;justify-content:flex-end;gap:10px;margin-top:8px;',
    btnPrimary:
      'padding:10px 16px;background:#1d4ed8;color:#ffffff;border:none;border-radius:8px;font-weight:600;font-size:14px;cursor:pointer;',
    btnSecondary:
      'padding:10px 16px;background:#ffffff;color:#0f172a;border:1px solid #cbd5e1;border-radius:8px;font-weight:600;font-size:14px;cursor:pointer;',
    infoBox:
      'padding:12px 14px;border-radius:10px;background:#f8fafc;border:1px solid #e2e8f0;font-size:13px;color:#334155;',
    errBox:
      'display:none;padding:10px 12px;border-radius:8px;background:#fef2f2;border:1px solid #fecaca;color:#b91c1c;font-size:13px;font-weight:500;',
    okBox:
      'display:none;padding:10px 12px;border-radius:8px;background:#ecfdf5;border:1px solid #a7f3d0;color:#047857;font-size:13px;font-weight:500;'
  };

  class PulseFitPortalClient {
    constructor() {
      // API access is via window.PulseFit (supabase-client.js).
      this.currentUser = null;
    }

    async enforceAuth({ requiredUserType = null, redirectUrl = './index.html' } = {}) {
      try {
        const user = await window.PulseFit.currentUser();
        if (!user) {
          window.location.replace(redirectUrl);
          return null;
        }
        if (requiredUserType && user.userType !== requiredUserType) {
          window.location.replace(redirectUrl);
          return null;
        }
        this.currentUser = user;
        return user;
      } catch (err) {
        window.location.replace(redirectUrl);
        return null;
      }
    }

    // Was POST /api/query - now a PostgREST RPC call via the shared helper.
    async apiQuery(queryCode, params = {}) {
      return window.PulseFit.query(queryCode, params);
    }

    // Was POST /api/command - now the `command` Edge Function via the
    // shared helper.
    async apiCommand(commandCode, params = {}) {
      return window.PulseFit.command(commandCode, params);
    }

    // REST Helper - routes the old backend paths to their Supabase
    // equivalents via the shared helper (see supabase-client.js).
    // '/kiosk/checkin' here is the STAFF-authenticated scan (the staff
    // member is signed in), unlike the anonymous kiosk page.
    async callRest(path, options = {}) {
      if (path === '/kiosk/live') {
        return window.PulseFit.kioskLive();
      }
      if (path === '/kiosk/checkin') {
        const body = options.body ? JSON.parse(options.body) : {};
        return window.PulseFit.qrCheckin(body);
      }
      throw new Error('Unknown REST path: ' + path);
    }

    escapeHtml(str) {
      return String(str ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
    }
  }

  class PulseFitStaffDashboard extends PulseFitPortalClient {
    constructor() {
      super();
      this.liveData = null;
      this.consoleData = null;
      this.directoryData = { kpis: {}, members: [] };
      this.branchesData = [];
      this.setupStaffUI();
      this.init();
    }

    setupStaffUI() {
      const counts = {};
      document.querySelectorAll('button').forEach((el) => {
        if (el.id) return;
        const key =
          'staff_' +
          (el.textContent || 'control')
            .trim()
            .toLowerCase()
            .replace(/[^a-z0-9]+/g, '_')
            .replace(/^_|_$/g, '') +
          '_btn';
        counts[key] = (counts[key] || 0) + 1;
        el.id = key + (counts[key] > 1 ? '_' + counts[key] : '');
      });

      const panels = document.querySelectorAll('.staff-panel, [data-staff-panel]');
      if (panels.length > 0) this.selectStaffTab('overview');
    }

    selectStaffTab(tabKey) {
      const normalized = tabKey.toLowerCase();
      const panels = document.querySelectorAll('.staff-panel, [data-staff-panel]');

      if (panels.length > 0) {
        panels.forEach((panel) => {
          const pKey = (panel.getAttribute('data-staff-panel') || panel.id || '').toLowerCase();
          panel.classList.toggle('hidden', pKey !== normalized && !pKey.includes(normalized));
        });
      } else {
        const headingMap = {
          overview: 'Visits today',
          members: "Today's member activity",
          classes: "Today's schedule",
          notices: 'Published club updates'
        };
        const targetEl = Array.from(document.querySelectorAll('h1, h2, h3, p')).find(
          (el) => el.textContent.trim().toLowerCase() === (headingMap[normalized] || '').toLowerCase()
        );
        if (targetEl) targetEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }

      document.querySelectorAll('button, a').forEach((btn) => {
        const txt = btn.textContent.replace(/\s+/g, ' ').trim().toLowerCase();
        if (['overview', 'members', 'classes', 'notices'].includes(txt)) {
          const active = txt === normalized;
          btn.classList.toggle('bg-secondary', active);
          btn.classList.toggle('font-semibold', active);
          btn.classList.toggle('text-primary', active && btn.classList.contains('flex-col'));
        }
      });
    }

    async init() {
      const user = await this.enforceAuth({ requiredUserType: 'staff' });
      if (!user) return;

      // H7: a temporary password must be changed before any dashboard
      // use — send the user back to the change-password screen.
      // N1: the profiles read itself can fail with 403
      // password_change_required when the flag was set after this
      // session started — same redirect, not a blank dashboard.
      try {
        if (await window.PulseFit.mustChangePassword()) {
          window.location.replace('./index.html?change_password=1');
          return;
        }
      } catch (err) {
        if (window.PulseFit.isPasswordChangeRequired(err)) {
          window.location.replace('./index.html?change_password=1');
          return;
        }
        // Any other profiles-read failure: proceed (old behaviour —
        // 'unknown' means 'no forced change'); the login flow itself
        // still enforces the flag.
      }

      await this.loadStaffData();
      this.bindActions();
    }

    async loadStaffData() {
      try {
        const [liveRes, branches] = await Promise.all([
          this.callRest('/kiosk/live', { method: 'GET' }),
          this.apiQuery('Q_ALL_BRANCHES').catch(() => [])
        ]);

        this.liveData = liveRes;
        this.branchesData = Array.isArray(branches) ? branches : [];

        if (this.currentUser?.permissions?.can_view_demographics) {
          this.directoryData = await this.apiQuery('Q_MEMBER_DIRECTORY', { limit: 50 }).catch(() => ({
            kpis: {},
            members: []
          }));
        }

        if (this.currentUser?.permissions?.can_view_analytics) {
          this.consoleData = await this.apiQuery('Q_OWNER_CONSOLE_INIT').catch(() => null);
        }

        this.renderStaffUI();
      } catch (err) {
        console.error('[Staff Operations] Failed to load live data:', err);
      }
    }
    renderStaffUI() {
      const branchName =
        this.liveData?.branch?.name ||
        this.branchesData.at(0)?.name ||
        'Downtown Club';

      const staffName = this.consoleData?.dashboard?.owner?.name || 'Alex';
      const firstName = staffName.split(' ').at(0) || 'Alex';

      const hour = new Date().getHours();
      const greeting = hour < 12 ? 'Good morning' : hour < 17 ? 'Good afternoon' : 'Good evening';
      const dateStr = new Date().toLocaleDateString('en-GB', {
        weekday: 'long',
        day: 'numeric',
        month: 'long'
      });

      this.replaceExactText('Good morning, Alex', `${greeting}, ${firstName}`);
      this.replaceTextContaining('Downtown Club ·', `${branchName} · ${dateStr}`);

      const visitsToday =
        this.liveData?.today_count ??
        this.directoryData?.kpis?.checked_in_today;
      if (typeof visitsToday === 'number') {
        this.replaceExactText('318', visitsToday.toLocaleString('en-IN'));
      }

      const members = Array.isArray(this.directoryData?.members) ? this.directoryData.members : [];
      const activityTable = Array.from(document.querySelectorAll('table')).find((t) =>
        /last visit/i.test(t.textContent)
      );
      if (activityTable && members.length > 0) {
        const tbody = activityTable.querySelector('tbody');
        if (tbody) {
          tbody.innerHTML = members
            .slice(0, 8)
            .map((m) => {
              const name = this.escapeHtml(m.full_name || 'Member');
              const code = this.escapeHtml(m.member_code || '');
              const plan = this.escapeHtml(m.plan_name || 'Active Plan');
              const lastVisit = this.formatLastVisit(m.last_checkin_at);
              return (
                '<tr class="border-t border-border">' +
                `<td class="py-3.5 pr-4 font-medium">${name} <span class="text-xs text-muted-foreground">(${code})</span></td>` +
                `<td class="py-3.5 pr-4 text-sm text-muted-foreground">${plan}</td>` +
                `<td class="py-3.5 pr-4 text-sm text-muted-foreground">${lastVisit}</td>` +
                `<td class="py-3.5 text-right"><button type="button" class="staff-profile-btn text-sm font-semibold text-primary hover:underline" data-member-id="${this.escapeHtml(m._id)}" data-member-name="${name}" data-plan-name="${plan}" data-membership-id="${this.escapeHtml(m.membership_id || '')}">Open profile</button></td>` +
                '</tr>'
              );
            })
            .join('');
        }
      }
    }

    formatLastVisit(dateVal) {
      if (!dateVal) return 'Never';
      const dt = new Date(dateVal);
      const now = new Date();
      const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate());
      const startOfYesterday = new Date(startOfToday);
      startOfYesterday.setDate(startOfToday.getDate() - 1);

      const timeStr = dt.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
      if (dt >= startOfToday) return `Today, ${timeStr}`;
      if (dt >= startOfYesterday) return 'Yesterday';
      return dt.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
    }

    bindActions() {
      document.addEventListener('click', async (e) => {
        const btn = e.target.closest('button, a');
        if (!btn) return;

        const label = btn.textContent.replace(/\s+/g, ' ').trim();
        const lower = label.toLowerCase();

        if (['overview', 'members', 'classes', 'notices'].includes(lower)) {
          e.preventDefault();
          this.selectStaffTab(lower);
          return;
        }

        if (lower === 'view all') {
          e.preventDefault();
          this.selectStaffTab('members');
          return;
        }

        if (lower === 'scan member') {
          e.preventDefault();
          this.openScanMemberModal();
          return;
        }

        if (lower === 'end shift') {
          e.preventDefault();
          await window.PulseFit.signOut().catch(() => {});
          sessionStorage.removeItem('pulsefit_user');
          window.location.replace('./index.html');
          return;
        }

        // Sign out button at the end of the notices panel (last
        // panel; id staff-sign-out-btn in staff_dashboard.html). Same
        // behaviour as End shift: PulseFit.signOut() + redirect.
        if (lower === 'sign out') {
          e.preventDefault();
          await window.PulseFit.signOut().catch(() => {});
          sessionStorage.removeItem('pulsefit_user');
          window.location.replace('./index.html');
          return;
        }

        if (lower === 'review' || lower === 'open profile' || btn.classList.contains('staff-profile-btn')) {
          e.preventDefault();
          const row = btn.closest('tr, div[class*="rounded"], div[class*="border"], li');
          const memberName = btn.getAttribute('data-member-name') || this.extractRowMemberName(row);
          const memberId = btn.getAttribute('data-member-id') || '';
          const membershipId = btn.getAttribute('data-membership-id') || '';
          const planName = btn.getAttribute('data-plan-name') || 'Active Membership';
          this.openMemberSupportModal({ memberId, membershipId, memberName, planName });
          return;
        }

        if (lower === 'find member') {
          e.preventDefault();
          this.openFindMemberModal();
          return;
        }

        if (lower === 'open roster' || lower === 'manage check-ins') {
          e.preventDefault();
          const card = btn.closest('div[class*="rounded"], section, article');
          const heading = card ? card.querySelector('h2, h3') : null;
          this.openRosterModal(heading ? heading.textContent.trim() : 'Class Roster');
          return;
        }

        if (lower === 'view offer details') {
          e.preventDefault();
          this.openOfferDetailsModal();
          return;
        }

        if (lower === '+ draft notice' || lower === 'draft notice') {
          e.preventDefault();
          this.openDraftNoticeModal();
          return;
        }

        if (lower === 'preview notice') {
          e.preventDefault();
          this.openPreviewNoticeModal();
          return;
        }

        if (lower === 'copy notice link') {
          e.preventDefault();
          const url = `${window.location.origin}/notices/sauna-servicing`;
          await navigator.clipboard.writeText(url).catch(() => {});
          const orig = btn.innerHTML;
          btn.textContent = 'Copied ✓';
          setTimeout(() => (btn.innerHTML = orig), 2000);
          return;
        }
      });
    }

    extractRowMemberName(container) {
      if (!container) return 'Member';
      const skip = new Set(['review', 'open profile', 'yesterday']);
      const node = Array.from(container.querySelectorAll('p, span, td, div')).find(
        (el) =>
          el.children.length === 0 &&
          el.textContent.trim().length > 2 &&
          !skip.has(el.textContent.trim().toLowerCase()) &&
          !/^today,/i.test(el.textContent.trim())
      );
      return node ? node.textContent.trim() : 'Member';
    }
    openModal(title, bodyHtml) {
      this.closeModal();
      const backdrop = document.createElement('div');
      backdrop.id = 'pf-staff-modal';
      backdrop.style.cssText = MODAL_STYLES.backdrop;
      backdrop.innerHTML =
        `<div style="${MODAL_STYLES.card}">` +
        `<div style="${MODAL_STYLES.header}">` +
        `<h3 style="${MODAL_STYLES.title}">${this.escapeHtml(title)}</h3>` +
        `<button type="button" id="pf-staff-modal-close" aria-label="Close" style="${MODAL_STYLES.closeBtn}">&times;</button>` +
        `</div>` +
        `<div>${bodyHtml}</div>` +
        `</div>`;

      document.body.appendChild(backdrop);
      document.getElementById('pf-staff-modal-close')?.addEventListener('click', (e) => {
        e.preventDefault();
        this.closeModal();
      });
      backdrop.querySelectorAll('.pf-modal-cancel').forEach((b) =>
        b.addEventListener('click', (e) => {
          e.preventDefault();
          this.closeModal();
        })
      );
      backdrop.addEventListener('click', (e) => {
        if (e.target === backdrop) this.closeModal();
      });
    }

    closeModal() {
      document.getElementById('pf-staff-modal')?.remove();
    }

    openScanMemberModal() {
      const branchId = this.liveData?.branch?._id || this.branchesData.at(0)?._id || '';
      const html =
        `<form id="pf-staff-scan-form" style="${MODAL_STYLES.form}">` +
        `<div id="pf-staff-scan-err" style="${MODAL_STYLES.errBox}"></div>` +
        `<div id="pf-staff-scan-ok" style="${MODAL_STYLES.okBox}"></div>` +
        `<p style="margin:0;font-size:13px;color:#475569;">Enter member code (e.g. <strong>MEM-100001</strong>) or 10-digit phone number to log attendance.</p>` +
        `<label style="${MODAL_STYLES.label}">Member ID or Phone<input type="text" name="member_id" required placeholder="MEM-100001 or 9876543210" style="${MODAL_STYLES.input}" /></label>` +
        `<label style="${MODAL_STYLES.label}">Activity / Zone<select name="activity_type" style="${MODAL_STYLES.input}">` +
        `<option value="Strength Floor">Strength Floor</option>` +
        `<option value="Group Class">Group Class</option>` +
        `<option value="Cardio Zone">Cardio Zone</option>` +
        `<option value="PT Session">PT Session</option></select></label>` +
        `<div style="${MODAL_STYLES.btnRow}">` +
        `<button type="button" class="pf-modal-cancel" style="${MODAL_STYLES.btnSecondary}">Cancel</button>` +
        `<button type="submit" id="pf-staff-scan-btn" style="${MODAL_STYLES.btnPrimary}">Check In Member</button>` +
        `</div></form>`;

      this.openModal('Scan / Check In Member', html);

      document.getElementById('pf-staff-scan-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const btn = document.getElementById('pf-staff-scan-btn');
        const errBox = document.getElementById('pf-staff-scan-err');
        const okBox = document.getElementById('pf-staff-scan-ok');
        errBox.style.display = 'none';
        okBox.style.display = 'none';

        btn.disabled = true;
        btn.textContent = 'Checking in...';
        const fd = new FormData(e.target);

        try {
          // H12: qr-checkin requires the currently displayed QR token.
          // The staff page fetches it the same way the kiosk does
          // (anonymous qr-payload for this branch); without a token
          // there is no check-in to attempt.
          let qrToken = null;
          if (branchId) {
            const qr = await window.PulseFit.qrPayload(branchId).catch(() => null);
            if (qr) {
              try {
                const parsed = typeof qr.qr_json === 'string' ? JSON.parse(qr.qr_json) : qr.qr_json;
                qrToken = (parsed && parsed.qr_token) || qr.qr_token || null;
              } catch (e) {
                qrToken = qr.qr_token || null;
              }
            }
          }
          if (!qrToken) throw new Error('QR not ready — please wait');
          // H12: {qr_token, member_code} or {qr_token, phone} — the
          // fields qr-checkin actually reads. Never member_id (only a
          // UUID is accepted there) and never branch_id/activity_type.
          const rawId = String(fd.get('member_id') || '').trim();
          const checkinBody = { qr_token: qrToken };
          if (/^\d{10}$/.test(rawId)) checkinBody.phone = rawId;
          else checkinBody.member_code = rawId.toUpperCase().startsWith('MEM-') ? rawId.toUpperCase() : 'MEM-' + rawId;
          const data = await this.callRest('/kiosk/checkin', {
            method: 'POST',
            body: JSON.stringify(checkinBody)
          });
          okBox.textContent = data.already_checked_in
            ? `${data.member_name} (${data.member_code}) already checked in today.`
            : `Attendance marked for ${data.member_name} (${data.member_code}) ✓`;
          okBox.style.display = 'block';
          await this.loadStaffData();
        } catch (err) {
          errBox.textContent = err.message;
          errBox.style.display = 'block';
        } finally {
          btn.disabled = false;
          btn.textContent = 'Check In Member';
        }
      });
    }

    openMemberSupportModal({ memberId, membershipId, memberName, planName }) {
      const html =
        `<div style="display:grid;gap:14px;">` +
        `<div style="${MODAL_STYLES.infoBox}">` +
        `<div style="font-size:15px;font-weight:700;color:#0f172a;">${this.escapeHtml(memberName)}</div>` +
        `<div style="margin-top:4px;">Plan: <strong>${this.escapeHtml(planName)}</strong></div>` +
        `</div>` +
        `<form id="pf-staff-note-form" style="${MODAL_STYLES.form}">` +
        `<label style="${MODAL_STYLES.label}">Desk Resolution Status` +
        `<select name="outcome" style="${MODAL_STYLES.input}">` +
        `<option value="resolved">Resolved at Front Desk</option>` +
        `<option value="renewed">Plan Renewed</option>` +
        `<option value="follow_up">Needs Follow-up</option>` +
        `</select></label>` +
        `<label style="${MODAL_STYLES.label}">Staff Note` +
        `<input type="text" name="notes" required placeholder="Add action summary..." style="${MODAL_STYLES.input}" /></label>` +
        `<div style="${MODAL_STYLES.btnRow}">` +
        `<button type="button" class="pf-modal-cancel" style="${MODAL_STYLES.btnSecondary}">Close</button>` +
        `<button type="submit" style="${MODAL_STYLES.btnPrimary}">Save Resolution</button>` +
        `</div></form></div>`;

      this.openModal(`Member Support · ${memberName}`, html);

      document.getElementById('pf-staff-note-form')?.addEventListener('submit', async (e) => {
        e.preventDefault();
        const fd = new FormData(e.target);
        if (memberId && membershipId) {
          await this.apiCommand('CMD_LOG_EXPIRY_REMINDER', {
            member_id: memberId,
            membership_id: membershipId,
            channel: 'front_desk',
            delivery_status: 'sent',
            follow_up_outcome: fd.get('outcome'),
            notes: fd.get('notes')
          }).catch(() => {});
        }
        this.closeModal();
      });
    }

    openFindMemberModal() {
      const members = Array.isArray(this.directoryData?.members) ? this.directoryData.members : [];
      const renderRows = (query = '') => {
        const list = members.filter(
          (m) =>
            (m.full_name || '').toLowerCase().includes(query.toLowerCase()) ||
            (m.member_code || '').toLowerCase().includes(query.toLowerCase())
        );
        if (!list.length) {
          return '<p style="padding:16px 0;text-align:center;font-size:13px;color:#64748b;">No matching members found.</p>';
        }
        return list
          .map(
            (m) =>
              '<div style="display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid #e2e8f0;padding:10px 0;font-size:13px;">' +
              `<div><div style="font-weight:600;color:#0f172a;">${this.escapeHtml(m.full_name)}</div>` +
              `<div style="font-size:12px;color:#64748b;">${this.escapeHtml(m.member_code)} · ${this.escapeHtml(m.plan_name || '')}</div></div>` +
              `<span style="border-radius:999px;background:#e0f2fe;color:#0369a1;padding:3px 10px;font-size:11px;font-weight:600;">${this.escapeHtml(m.status)}</span></div>`
          )
          .join('');
      };

      const html =
        `<div style="display:grid;gap:12px;">` +
        `<input type="search" id="pf-staff-search-input" placeholder="Search by name or MEM-100001..." style="${MODAL_STYLES.input}" />` +
        `<div id="pf-staff-search-list" style="max-height:260px;overflow-y:auto;">${renderRows()}</div>` +
        `<div style="${MODAL_STYLES.btnRow}"><button type="button" class="pf-modal-cancel" style="${MODAL_STYLES.btnSecondary}">Close</button></div>` +
        `</div>`;

      this.openModal('Find Member', html);

      document.getElementById('pf-staff-search-input')?.addEventListener('input', (e) => {
        const box = document.getElementById('pf-staff-search-list');
        if (box) box.innerHTML = renderRows(e.target.value);
      });
    }

    openRosterModal(classTitle) {
      const logs = Array.isArray(this.liveData?.recent_checkins) ? this.liveData.recent_checkins : [];
      const rows = logs.length
        ? logs
            .map(
              (l) =>
                '<div style="display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid #e2e8f0;padding:10px 0;font-size:13px;">' +
                `<span style="font-weight:600;color:#0f172a;">${this.escapeHtml(l.member?.full_name || 'Member')} (${this.escapeHtml(l.member?.member_code || '')})</span>` +
                '<span style="font-weight:600;color:#047857;">Checked in</span></div>'
            )
            .join('')
        : '<p style="padding:12px 0;font-size:13px;color:#64748b;">No check-ins recorded for this session yet.</p>';

      this.openModal(
        `Roster · ${classTitle}`,
        rows + `<div style="${MODAL_STYLES.btnRow}"><button type="button" class="pf-modal-cancel" style="${MODAL_STYLES.btnSecondary}">Close</button></div>`
      );
    }

    openOfferDetailsModal() {
      const offer = this.consoleData?.operations?.offers?.at(0);
      const html =
        `<div style="display:grid;gap:12px;font-size:14px;color:#334155;">` +
        `<p style="margin:0;">${this.escapeHtml(
          offer?.description ||
            'Active members can issue complimentary guest day passes from their Member Portal for redemption before 30 June.'
        )}</p>` +
        `<div style="${MODAL_STYLES.infoBox}">` +
        `<div>Eligible Plan: <strong>${this.escapeHtml(offer?.eligible_plan_name || 'All Active Plans')}</strong></div>` +
        `<div style="margin-top:4px;">Claims This Month: <strong>${offer?.claims_count ?? 64}</strong></div>` +
        `</div>` +
        `<div style="${MODAL_STYLES.btnRow}"><button type="button" class="pf-modal-cancel" style="${MODAL_STYLES.btnPrimary}">OK</button></div>` +
        `</div>`;

this.openModal(offer?.title || 'Guest Pass Campaign', html);
}
openDraftNoticeModal() {
const branchOptions = this.branchesData
.map((b) => `<option value="${this.escapeHtml(b._id)}">${this.escapeHtml(b.name)}</option>`)
.join('');
const html =
`<form id="pf-staff-notice-form" style="${MODAL_STYLES.form}">` +
`<div id="pf-staff-notice-err" style="${MODAL_STYLES.errBox}"></div>` +
(branchOptions
? `<label style="${MODAL_STYLES.label}">Branch<select name="branch_id" required style="${MODAL_STYLES.input}">${branchOptions}</select></label>`
: '') +
`<label style="${MODAL_STYLES.label}">Notice Title<input type="text" name="title" required placeholder="e.g. Sauna servicing" style="${MODAL_STYLES.input}" /></label>` +
`<label style="${MODAL_STYLES.label}">Schedule Window<input type="text" name="schedule_window" required placeholder="25 June · 1:00–4:00 PM" style="${MODAL_STYLES.input}" /></label>` +
`<label style="${MODAL_STYLES.label}">Affected Zone<input type="text" name="affected_zone" value="Wellness / Sauna" style="${MODAL_STYLES.input}" /></label>` +
`<div style="${MODAL_STYLES.btnRow}">` +
`<button type="button" class="pf-modal-cancel" style="${MODAL_STYLES.btnSecondary}">Cancel</button>` +
`<button type="submit" id="pf-staff-notice-submit" style="${MODAL_STYLES.btnPrimary}">Publish Notice</button>` +
`</div></form>`;
this.openModal('Draft Maintenance Notice', html);
document.getElementById('pf-staff-notice-form')?.addEventListener('submit', async (e) => {
e.preventDefault();
const btn = document.getElementById('pf-staff-notice-submit');
const errBox = document.getElementById('pf-staff-notice-err');
errBox.style.display = 'none';
btn.disabled = true;
btn.textContent = 'Publishing...';
const params = Object.fromEntries(new FormData(e.target).entries());
try {
if (params.branch_id) {
await this.apiCommand('CMD_CREATE_NOTICE', params);
}
this.closeModal();
await this.loadStaffData();
} catch (err) {
errBox.textContent = err.message;
errBox.style.display = 'block';
btn.disabled = false;
btn.textContent = 'Publish Notice';
}
});
}
openPreviewNoticeModal() {
const notice = this.consoleData?.operations?.notices?.at(0);
const html =
`<div style="${MODAL_STYLES.infoBox}">` +
`<span style="display:inline-block;border-radius:6px;background:#d1fae5;color:#047857;padding:2px 8px;font-size:11px;font-weight:700;">Live Notice</span>` +
`<h4 style="margin:8px 0 4px;font-size:16px;font-weight:700;color:#0f172a;">${this.escapeHtml(notice?.title || 'Sauna servicing')}</h4>` +
`<p style="margin:0;font-size:13px;color:#475569;">${this.escapeHtml( notice?.schedule_window || '25 June · 1:00–4:00 PM' )} · Published to all active members.</p>` +
`</div>` +
`<div style="${MODAL_STYLES.btnRow}"><button type="button" class="pf-modal-cancel" style="${MODAL_STYLES.btnPrimary}">OK</button></div>`;
this.openModal('Member Portal Notice Preview', html);
}
replaceExactText(targetText, newText) {
const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null, false);
let node;
while ((node = walker.nextNode())) {
if (node.nodeValue.trim() === targetText) {
node.nodeValue = newText;
}
}
}
replaceTextContaining(phrase, newText) {
const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null, false);
let node;
while ((node = walker.nextNode())) {
if (node.nodeValue.includes(phrase)) {
node.nodeValue = newText;
}
}
}
}
if (document.readyState === 'loading') {
document.addEventListener('DOMContentLoaded', () => new PulseFitStaffDashboard());
} else {
new PulseFitStaffDashboard();
}
})();