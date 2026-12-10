(function () {
  class PulseFitPortalClient {
    constructor() {
      // API access is via window.PulseFit (supabase-client.js).
      this.currentUser = null;
    }

    async enforceAuth({ requiredUserType = null, requiredPermission = null, redirectUrl = './index.html' } = {}) {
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
        if (requiredPermission && (!user.permissions || user.permissions[requiredPermission] !== true)) {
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

    // Was POST /api/command - now the `command` Edge Function (with the
    // register-member / renew-member special cases) via the shared helper.
    async apiCommand(commandCode, params = {}) {
      return window.PulseFit.command(commandCode, params);
    }

    async logout(redirectUrl = './index.html') {
      await window.PulseFit.signOut().catch(() => {});
      sessionStorage.removeItem('pulsefit_user');
      window.location.replace(redirectUrl);
    }

    setText(id, text) {
      const el = document.getElementById(id);
      if (el) el.textContent = text;
    }

    escapeHtml(str) {
      return String(str ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
    }

    downloadCsv(rows, filename) {
      const csvContent = rows
        .map((row) =>
          row
            .map((cell) => '"' + String(cell ?? '').replace(/"/g, '""') + '"')
            .join(',')
        )
        .join('\n');

      const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    }
  }

  class PulseFitOwnerDashboard extends PulseFitPortalClient {
      constructor() {
      super();
      this.dashboardData = null;
      this.expiringData = null;
      this.retentionData = null;
      this.directoryData = null;
      this.operationsData = { events: [], offers: [], notices: [], dietCharts: [] };
      this.invoicesData = [];
      this.plansData = [];
      this.branchesData = [];

      // View Members screen (data-owner-panel="view-members"): the full
      // member directory at the 200-row RPC cap, with a client-side
      // All/Active/Expired filter and an in-view member profile.
      this.viewMembersRows = null;
      this.viewMembersJoined = {};
      this.viewMembersFilter = 'all';
      this.viewMembersOpenId = null;
      this.viewMembersCapped = false;
      this.viewMembersLoading = false;
      this._vmPhotoObserver = null;

      this.setupOwnerUI();
      this.init();
    }

    setupOwnerUI() {
      // 1. Auto-assign IDs to buttons missing an ID
      const counts = {};
      document.querySelectorAll('button').forEach((el) => {
        if (el.id) return;
        const key = el.getAttribute('data-owner-tab')
          ? 'owner_' + el.getAttribute('data-owner-tab') + '_tab_btn'
          : 'owner_' +
            (el.textContent || 'control')
              .trim()
              .toLowerCase()
              .replace(/[^a-z0-9]+/g, '_')
              .replace(/^_|_$/g, '') +
            '_btn';
        counts[key] = (counts[key] || 0) + 1;
        el.id = key + (counts[key] > 1 ? '_' + counts[key] : '');
      });

      // 2. Update "Add member account" button
      const memberButton = document.querySelector('[data-owner-panel="members"] button');
      if (memberButton) {
        memberButton.id = 'owner_add_member_account_btn';
        memberButton.innerHTML =
          '<iconify-icon icon="lucide:user-plus" class="mr-2 align-middle"></iconify-icon>Add member account';
      }

      // 3. Inject live "Latest invoice" & "Membership Plans" cards into memberships panel
      const membershipsPanel = document.querySelector('[data-owner-panel="memberships"]');
      if (membershipsPanel) {
        if (!document.getElementById('owner_previous_invoice_div')) {
          const invoice = document.createElement('article');
          invoice.id = 'owner_previous_invoice_div';
          invoice.className = 'rounded-xl border border-border bg-card p-6';
          invoice.innerHTML =
            '<div class="flex flex-wrap items-start justify-between gap-4">' +
            '<div><p class="text-sm font-medium text-muted-foreground">Latest invoice</p>' +
            '<h3 id="latest-inv-title" class="mt-1 font-heading text-lg font-semibold">Loading latest billing...</h3>' +
            '<p id="latest-inv-meta" class="mt-2 text-sm text-muted-foreground">Fetching from database</p></div>' +
            '<span id="latest-inv-status" class="rounded-full bg-accent px-3 py-1 text-xs font-semibold text-accent-foreground">—</span></div>' +
            '<div class="mt-5 flex flex-wrap items-end justify-between gap-4 border-t border-border pt-4">' +
            '<div><p class="text-xs text-muted-foreground">Amount received</p>' +
            '<p id="latest-inv-amount" class="mt-1 font-heading text-2xl font-bold">₹0.00</p></div>' +
            '<button id="owner_view_previous_invoice_btn" class="min-h-11 rounded-lg bg-secondary px-4 text-sm font-semibold text-secondary-foreground">' +
            '<iconify-icon icon="lucide:eye" class="mr-2 align-middle"></iconify-icon>View invoice</button></div>';
          membershipsPanel.appendChild(invoice);
        }

        if (!document.getElementById('owner_plans_manager_div')) {
          const plansBox = document.createElement('section');
          plansBox.id = 'owner_plans_manager_div';
          plansBox.className = 'mt-6 rounded-xl border border-border bg-card p-6';
          plansBox.innerHTML =
            '<div class="flex flex-wrap items-center justify-between gap-3 mb-4">' +
            '<div><h3 class="font-heading text-lg font-semibold">Membership Plans</h3>' +
            '<p class="text-sm text-muted-foreground">Adjust pricing, PT inclusions, or toggle plan availability</p></div></div>' +
            '<div id="owner-plans-list" class="grid gap-4 md:grid-cols-2"></div>';
          membershipsPanel.appendChild(plansBox);
        }
      }

      // 3b. View Members screen: a dedicated panel (data-owner-panel=
      // "view-members") toggled by selectOwnerTab like the other four
      // tabs, plus the "View members" button in the Members panel
      // header next to "Add member account". The section has no sidebar
      // button — it opens from the header button (bound directly here,
      // NOT via data-owner-tab, so selectOwnerTab's nav restyling never
      // touches it) and returns via its own Back button.
      const membersPanel = document.querySelector('[data-owner-panel="members"]');
      if (membersPanel) {
        const accountBtn = document.getElementById('owner_add_member_account_btn');
        if (accountBtn) {
          const viewBtn = document.createElement('button');
          viewBtn.type = 'button';
          viewBtn.id = 'owner_view_members_btn';
          viewBtn.className = 'min-h-11 rounded-lg bg-secondary px-4 text-sm font-semibold text-secondary-foreground';
          viewBtn.innerHTML = '<iconify-icon icon="lucide:users" class="mr-2 align-middle"></iconify-icon>View members';
          viewBtn.addEventListener('click', (e) => {
            e.preventDefault();
            this.selectOwnerTab('view-members');
          });
          // Keep both header buttons in ONE div so they stay together as a unit
          // (justify-between + wrap used to spread them apart on narrow screens).
          const btnWrap = document.createElement('div');
          btnWrap.className = 'flex flex-wrap items-center gap-2';
          accountBtn.before(btnWrap);
          btnWrap.appendChild(accountBtn);
          btnWrap.appendChild(viewBtn);
        }

        if (!document.querySelector('[data-owner-panel="view-members"]')) {
          const vmSection = document.createElement('section');
          vmSection.setAttribute('data-owner-panel', 'view-members');
          vmSection.className = 'owner-panel hidden space-y-6';
          vmSection.innerHTML =
            '<div class="flex flex-wrap items-center justify-between gap-4">' +
            '<div class="flex flex-wrap items-center gap-3">' +
            '<button id="vm-back-btn" type="button" class="min-h-11 rounded-lg border border-border bg-card px-4 text-sm font-semibold">← Back</button>' +
            '<div><p class="text-sm font-medium text-muted-foreground">Member directory</p>' +
            '<h2 class="mt-1 font-heading text-xl font-bold">All members</h2></div></div>' +
            '</div>' +
            '<p id="vm-count-note" class="text-sm text-muted-foreground"></p>' +
            '<div id="vm-filters" class="flex flex-wrap gap-2">' +
            '<button type="button" data-vm-filter="all" class="vm-filter-btn min-h-11 rounded-full border border-border bg-secondary px-4 text-sm font-semibold text-secondary-foreground">All</button>' +
            '<button type="button" data-vm-filter="active" class="vm-filter-btn min-h-11 rounded-full border border-border bg-card px-4 text-sm font-semibold text-muted-foreground">Active</button>' +
            '<button type="button" data-vm-filter="expired" class="vm-filter-btn min-h-11 rounded-full border border-border bg-card px-4 text-sm font-semibold text-muted-foreground">Expired</button></div>' +
            '<div id="vm-profile" class="hidden rounded-xl border border-border bg-card p-6"></div>' +
            '<div id="vm-list" class="space-y-3"><p class="text-sm text-muted-foreground">Loading members…</p></div>';
          membersPanel.parentNode.appendChild(vmSection);
        }

        // Static controls are bound once; the list/profile contents are
        // re-rendered by renderViewMembers().
        document.getElementById('vm-back-btn').addEventListener('click', (e) => {
          e.preventDefault();
          this.handleViewMembersBack();
        });
        document.querySelectorAll('#vm-filters .vm-filter-btn').forEach((btn) => {
          btn.addEventListener('click', (e) => {
            e.preventDefault();
            this.viewMembersFilter = btn.getAttribute('data-vm-filter') || 'all';
            this.renderViewMembers();
          });
        });
        document.getElementById('vm-list').addEventListener('click', (e) => {
          const row = e.target.closest('.vm-row');
          if (!row) return;
          this.openViewMemberProfile(row.getAttribute('data-member-id'));
        });
      }

      // 4. Default state: show 'overview' and hide other sections
      this.selectOwnerTab('overview');

      // 5. Switch visible section when a nav button is clicked
      document.addEventListener('click', (e) => {
        const tabBtn = e.target.closest('.owner-tab, [data-owner-tab]');
        if (!tabBtn) return;

        e.preventDefault();
        const tab = tabBtn.getAttribute('data-owner-tab');
        console.log(tab + ' tab button pressed');
        this.selectOwnerTab(tab);
      });
    }
    selectOwnerTab(tab) {
      if (!tab) return;

      // A new tab should always open from the top, not from wherever the
      // previous tab was scrolled to.
      window.scrollTo(0, 0);

      document.querySelectorAll('.owner-panel').forEach((panel) => {
        const isSelected = panel.getAttribute('data-owner-panel') === tab;
        panel.classList.toggle('hidden', !isSelected);
      });

      document.querySelectorAll('.owner-tab, [data-owner-tab]').forEach((item) => {
        const isVisible = item.getAttribute('data-owner-tab') === tab;
        const isMobileNav = item.classList.contains('flex-col');

        if (isMobileNav) {
          item.className = isVisible
            ? 'owner-tab flex min-h-11 flex-col items-center justify-center gap-1 text-xs font-semibold text-primary'
            : 'owner-tab flex min-h-11 flex-col items-center justify-center gap-1 text-xs text-muted-foreground';
        } else {
          item.className = isVisible
            ? 'owner-tab flex w-full items-center gap-3 rounded-lg bg-secondary px-4 py-3 font-semibold text-secondary-foreground'
            : 'owner-tab flex w-full items-center gap-3 rounded-lg px-4 py-3 text-muted-foreground';
        }

        item.querySelectorAll('iconify-icon').forEach((icon) => {
          icon.classList.toggle('text-primary', isVisible);
        });
      });

      // View Members is a sub-screen of the Members tab, not a sidebar
      // tab: opening it (re-)loads the directory at the 200-row RPC
      // cap through the existing QUERY_RPC_MAP path.
      if (tab === 'view-members') {
        this.openViewMembers();
      }

    }

    async init() {
      const user = await this.enforceAuth({
        requiredUserType: 'staff',
        requiredPermission: 'can_view_analytics'
      });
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

      await this.loadAllMetrics();
      this.bindActions();
    }

    async loadAllMetrics() {
      try {
        const permissions = (this.currentUser && this.currentUser.permissions) || {};
        const canManageBilling = Boolean(permissions.can_manage_billing);

        const bundle = await this.apiQuery('Q_OWNER_CONSOLE_INIT');

        this.dashboardData = bundle.dashboard || {};
        this.expiringData = bundle.expiryAlerts || { count: 0, expiring_memberships: [] };
        this.retentionData = bundle.retentionAlerts || { count: 0, at_risk_members: [] };
        this.branchesData = Array.isArray(bundle.branches) ? bundle.branches : [];
        this.invoicesData = Array.isArray(bundle.recentInvoices) ? bundle.recentInvoices : [];
        this.plansData = Array.isArray(bundle.plans) ? bundle.plans : [];
        this.directoryData = bundle.memberDirectory || { kpis: {}, members: [] };
        this.operationsData = bundle.operations || { events: [], offers: [], notices: [], dietCharts: [] };

        const visits = this.dashboardData.visits || {};
        const yoySeries = Array.isArray(this.dashboardData.yoy_chart_series)
          ? this.dashboardData.yoy_chart_series
          : [];
        const visitsSeries = this.dashboardData.visits_monthly_series;

        this.renderHeader(this.dashboardData);
        this.renderKpis(this.dashboardData, this.expiringData);
        this.renderYoYChart(yoySeries, 6);
        // Monthly visits chart: only when the deployed RPC returns the
        // series. An older RPC has no such field — hide the card so the
        // panel renders exactly as before (no chart, no error).
        if (Array.isArray(visitsSeries)) {
          this.renderVisitsMonthlyChart(visitsSeries, 6);
        } else {
          const monthlyCard = document.getElementById('visits-monthly-card');
          if (monthlyCard) monthlyCard.style.display = 'none';
        }
        this.hydrateOverviewCards(this.dashboardData, this.expiringData, this.retentionData);
        this.hydrateOperationsCards(this.operationsData, this.dashboardData);
        this.hydrateMembersPanel(this.directoryData);
        this.hydrateAllDashboardTables(this.directoryData, this.expiringData);
        this.renderVisits(visits);
        this.renderYoYChart(yoySeries, 12);
        this.renderRetention(this.retentionData);
        this.renderLatestInvoiceCard(this.invoicesData);
        this.renderPlansManager(this.plansData, canManageBilling);
        this.loadRecentMessages();
      } catch (err) {
        console.error('[Owner Dashboard] Failed to load metrics:', err);
      }
    }

    // Recent WhatsApp messages: joining + renewal confirmations the app
    // generated. Delivery cannot be confirmed, so each entry carries a
    // Resend button for when the member never received it.
    // H7: the preview below shows m.message exactly as the API returns
    // it. The server now stores/returns the REDACTED message (no
    // password); this code must never rebuild, un-redact, or log the
    // message text — it only renders the first two lines, escaped.
    async loadRecentMessages() {
      const listEl = document.getElementById('recent-messages-list');
      if (!listEl) return;
      try {
        const messages = await window.PulseFit.recentMessages(20);
        if (!Array.isArray(messages) || messages.length === 0) {
          listEl.innerHTML = '<p class="text-sm text-muted-foreground">No messages generated yet. Registration and renewal confirmations will appear here.</p>';
          return;
        }
        listEl.innerHTML = messages.map((m) => {
          const isRenewal = m.type === 'renewal';
          const badgeLabel = isRenewal ? 'Renewal' : 'Joining';
          const badgeStyle = isRenewal
            ? 'background:#e7f0ff;color:#1d4ed8;'
            : 'background:#ddf8b4;color:#18321b;';
          const when = m.created_at
            ? new Date(m.created_at).toLocaleString('en-IN', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })
            : '';
          const preview = String(m.message || '').split('\n').slice(0, 2).join(' ');
          const resentNote = m.resent_count ? ' \u00b7 Resent ' + m.resent_count + 'x' : '';
          return '<div style="border:1px solid #e2e8f0;border-radius:10px;padding:12px;">' +
            '<div style="display:flex;justify-content:space-between;gap:8px;align-items:flex-start;">' +
            '<div><span style="display:inline-block;border-radius:999px;padding:2px 8px;font-size:11px;font-weight:700;' + badgeStyle + '">' + badgeLabel + '</span> ' +
            '<strong style="font-size:14px;">' + this.escapeHtml(m.member_name || '') + '</strong> ' +
            '<span style="font-size:12px;color:#64748b;">' + this.escapeHtml(m.member_code || '') + '</span></div>' +
            '<span style="font-size:12px;color:#64748b;white-space:nowrap;">' + this.escapeHtml(when) + '</span></div>' +
            '<p style="margin:8px 0 0;font-size:13px;line-height:1.5;color:#334155;">' + this.escapeHtml(preview) + '</p>' +
            '<div style="margin-top:10px;display:flex;justify-content:space-between;align-items:center;gap:8px;">' +
            '<span style="font-size:12px;color:#64748b;">' + this.escapeHtml(m.invoice_number || '') + this.escapeHtml(resentNote) + '</span>' +
            '<button type="button" data-resend-message-id="' + this.escapeHtml(m.id) + '" style="padding:8px 12px;background:#25d366;color:#ffffff;border:none;border-radius:8px;font-weight:600;font-size:13px;cursor:pointer;">Resend</button>' +
            '</div></div>';
        }).join('');
      } catch (err) {
        listEl.innerHTML = '<p class="text-sm text-muted-foreground">Could not load recent messages.</p>';
      }
    }

    async resendMessage(messageId, button) {
      if (!messageId) return;
      if (button) {
        button.disabled = true;
        button.textContent = 'Sending...';
      }
      try {
        const payload = await window.PulseFit.resendMessage(messageId);
        // Open the prefilled chat in this click handler (a user gesture).
        window.open(payload.url, '_blank');
        this.openModal(
          'Confirmation ready to resend',
          '<p style="font-size:14px;line-height:1.6;color:#334155;">WhatsApp should have opened with the ' + this.escapeHtml(payload.type === 'renewal' ? 'renewal' : 'joining') + ' confirmation for <strong>' + this.escapeHtml(payload.member_name || '') + '</strong>. If it did not open, tap below.</p>' +
            '<a href="' +
            this.escapeHtml(payload.url) +
            '" target="_blank" rel="noopener" style="display:block;margin-top:14px;padding:11px;background:#25d366;color:#ffffff;border-radius:8px;font-weight:600;font-size:14px;text-align:center;text-decoration:none;">Send on WhatsApp</a>'
        );
        await this.loadRecentMessages();
      } catch (err) {
        if (button) {
          button.disabled = false;
          button.textContent = 'Resend';
        }
        this.openModal('Could not resend', '<p style="font-size:14px;line-height:1.6;color:#334155;">' + this.escapeHtml(err.message) + '</p>');
      }
    }

    hydrateAllDashboardTables(directory, expiryAlerts) {
      const tables = Array.from(document.querySelectorAll('table'));
      const now = new Date();
      const cutoff14d = new Date(Date.now() - 14 * 86400000);

      // Table 1: "Active user details" (Header contains "Last visit")
      const directoryTable = tables.find((t) => /last visit/i.test(t.textContent));
      if (directoryTable && directory) {
        const tbody = directoryTable.querySelector('tbody');
        const membersList = Array.isArray(directory.members) ? directory.members : [];

        if (tbody) {
          // Build the desktop table rows and the mobile cards from the same
          // member data. The table shows on md+ screens; the cards are the
          // phone layout (see #members-cards in the HTML).
          const rows = [];
          const cards = [];
          membersList.forEach((m) => {
            const name = this.escapeHtml(m.full_name || 'Member');
            const code = this.escapeHtml(m.member_code || '');
            const plan = this.escapeHtml(m.plan_name || 'Standard Plan');
            const lastVisit = this.formatLastVisit(m.last_checkin_at);
            const memberId = this.escapeHtml(m._id);
            const membershipId = this.escapeHtml(m.membership_id || '');

            const isExpired =
              (m.membership_status && m.membership_status === 'expired') ||
              (m.expiry_date && new Date(m.expiry_date) <= now);
            const isInactive = !m.last_checkin_at || new Date(m.last_checkin_at) < cutoff14d;

            let statusHtml;
            if (isExpired) {
              statusHtml = `<button type="button" class="follow-up-btn rounded-full border border-red-300 bg-red-50 px-3 py-1 text-xs font-semibold text-red-700" data-action="expired" data-member-id="${memberId}" data-member-name="${name}" data-membership-id="${membershipId}">Expired</button>`;
            } else if (isInactive) {
              statusHtml = `<button type="button" class="follow-up-btn rounded-full border border-border bg-secondary px-3 py-1 text-xs font-semibold" data-action="followup" data-member-id="${memberId}" data-member-name="${name}" data-membership-id="${membershipId}">Follow up</button>`;
            } else {
              statusHtml = `<span class="rounded-full bg-accent px-3 py-1 text-xs font-semibold text-accent-foreground">Active</span>`;
            }

            // N1: re-issue the member's registration (login) OTP
            // — same pill styling as the follow-up action, on
            // every member row. Handled by the delegated
            // .reissue-otp-btn click in bindActions (§7).
            const otpHtml =
              `<button type="button" class="reissue-otp-btn rounded-full border border-border bg-secondary px-3 py-1 text-xs font-semibold" data-member-id="${memberId}" data-member-name="${name}">Re-issue OTP</button>`;

            const photoSpan = `<span class="member-photo inline-flex h-9 w-9 shrink-0 items-center justify-center overflow-hidden rounded-full bg-secondary align-middle text-xs font-bold" style="margin-right:8px;vertical-align:middle;" data-member-id="${memberId}" data-member-name="${this.escapeHtml(m.full_name || 'Member')}" data-has-photo="${m.photo_path ? '1' : ''}"></span>`;
            const photoSpanCard = `<span class="member-photo inline-flex h-11 w-11 shrink-0 items-center justify-center overflow-hidden rounded-full bg-secondary text-sm font-bold" data-member-id="${memberId}" data-member-name="${this.escapeHtml(m.full_name || 'Member')}" data-has-photo="${m.photo_path ? '1' : ''}"></span>`;

            rows.push(
              '<tr class="border-t border-border">' +
              `<td class="py-3.5 pr-4 font-medium">${photoSpan}${name} <span class="text-xs text-muted-foreground">(${code})</span></td>` +
              `<td class="py-3.5 pr-4 text-sm">${plan}</td>` +
              `<td class="py-3.5 pr-4 text-sm text-muted-foreground">${lastVisit}</td>` +
              `<td class="py-3.5"><div class="flex flex-wrap items-center gap-2">${statusHtml}${otpHtml}</div></td>` +
              '</tr>'
            );

            cards.push(
              '<article class="rounded-xl border border-border bg-card p-4">' +
              '<div class="flex items-center gap-3">' +
              photoSpanCard +
              '<div class="min-w-0 flex-1">' +
              `<p class="truncate font-semibold">${name}</p>` +
              `<p class="mt-0.5 truncate text-xs text-muted-foreground">(${code})</p>` +
              '</div>' +
              `<div class="shrink-0">${statusHtml}</div>` +
              '</div>' +
              '<div class="mt-3 flex items-center justify-between gap-3 border-t border-border pt-3">' +
              '<div class="min-w-0">' +
              `<p class="truncate text-sm font-medium">${plan}</p>` +
              `<p class="mt-0.5 truncate text-xs text-muted-foreground">Last visit ${lastVisit}</p>` +
              '</div>' +
              otpHtml +
              '</div>' +
              '</article>'
            );
          });

          tbody.innerHTML = membersList.length === 0
            ? '<tr><td colspan="4" class="py-4 text-sm text-muted-foreground">No members found.</td></tr>'
            : rows.join('');

          const cardsEl = document.getElementById('members-cards');
          if (cardsEl) {
            cardsEl.innerHTML = membersList.length === 0
              ? '<p class="py-4 text-sm text-muted-foreground">No members found.</p>'
              : cards.join('');
          }
        }
      }

      // Table 2: "Memberships expiring soon" (Header contains "Expires")
      const expiryTable = tables.find((t) => /expires/i.test(t.textContent));
      if (expiryTable && expiryAlerts) {
        const tbody = expiryTable.querySelector('tbody');
        const list = Array.isArray(expiryAlerts.expiring_memberships) ? expiryAlerts.expiring_memberships : [];

        if (tbody) {
          tbody.innerHTML = list.length === 0
            ? '<tr><td colspan="4" class="py-4 text-sm text-muted-foreground">No memberships expiring in the next 14 days.</td></tr>'
            : list
                .map((item) => {
                  const isExpired = new Date(item.expiry_date) <= now;
                  const daysLeft = Math.max(0, Math.ceil((new Date(item.expiry_date) - now) / 86400000));
                  const name = this.escapeHtml((item.member && item.member.full_name) || 'Member');
                  const code = this.escapeHtml((item.member && item.member.member_code) || '');
                  const memberId = this.escapeHtml((item.member && item.member._id) || '');
                  const planName = this.escapeHtml(item.plan_name || 'Standard Plan');

                  const btnLabel = isExpired ? 'Expired' : 'Follow up';
                  const btnAction = isExpired ? 'expired' : 'followup';
                  const btnColor = isExpired ? 'text-red-600' : 'text-primary';

                  return (
                    '<tr class="border-t border-border">' +
                    `<td class="py-3.5 pr-4 font-medium">${name} <span class="text-xs text-muted-foreground">(${code})</span></td>` +
                    `<td class="py-3.5 pr-4 text-sm">${planName}</td>` +
                    `<td class="py-3.5 pr-4 text-sm text-muted-foreground">${isExpired ? 'Expired' : `In ${daysLeft} day${daysLeft === 1 ? '' : 's'}`}</td>` +
                    `<td class="py-3.5 text-right"><button type="button" class="follow-up-btn text-sm font-semibold ${btnColor} hover:underline" data-action="${btnAction}" data-member-id="${memberId}" data-member-name="${name}" data-membership-id="${this.escapeHtml(item._id)}">${btnLabel}</button></td>` +
                    '</tr>'
                  );
                })
                .join('');
        }
      }

      // Profile photos (migration 009): fill the .member-photo circles
      // rendered above — photo when the member has one, the default
      // initials icon otherwise.
      this.fillMemberPhotos();
    }

    openRenewMemberModal(memberId, memberName) {
      const activePlans = (this.plansData || []).filter((p) => p.is_active);
      const planOptions = activePlans
        .map((p) => `<option value="${this.escapeHtml(p._id)}">${this.escapeHtml(p.name)} (₹${p.price})</option>`)
        .join('');

      const fieldStyle =
        'display:block;width:100%;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;margin-top:4px;font-size:14px;background-color:#ffffff;color:#0f172a;appearance:auto;';

      const formHtml =
        `<form id="pf-renew-member-form" style="display:grid;gap:12px;">` +
        `<div id="pf-renew-member-err" style="display:none;padding:10px;border-radius:8px;background:#fef2f2;color:#b91c1c;font-size:13px;"></div>` +
        `<p style="font-size:13px;color:#475569;margin:0;">Renewing subscription for <strong>${this.escapeHtml(memberName)}</strong>. Active plans stack onto their current expiry date.</p>` +
        `<label style="font-size:13px;font-weight:600;color:#334155;">Select Plan<select name="plan_id" required style="${fieldStyle}">${planOptions}</select></label>` +
        `<label style="font-size:13px;font-weight:600;color:#334155;">Payment Mode<select name="payment_mode" style="${fieldStyle}"><option value="UPI">UPI</option><option value="Card">Card</option><option value="Cash">Cash</option></select></label>` +
        `<button type="submit" id="pf-renew-submit" style="margin-top:8px;padding:11px;background:#047857;color:#ffffff;border:none;border-radius:8px;font-weight:600;font-size:14px;cursor:pointer;">Confirm Renewal & Generate Invoice</button>` +
        `</form>`;

      this.openModal('Renew Membership', formHtml);

      document.getElementById('pf-renew-member-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        e.stopPropagation();

        const btn = document.getElementById('pf-renew-submit');
        const errBox = document.getElementById('pf-renew-member-err');
        errBox.style.display = 'none';
        btn.disabled = true;
        btn.textContent = 'Processing...';

        const fd = new FormData(e.target);
        try {
          const result = await this.apiCommand('CMD_RENEW_MEMBERSHIP', {
            member_id: memberId,
            plan_id: fd.get('plan_id'),
            payment_mode: fd.get('payment_mode')
          });
          this.closeModal();
          await this.loadAllMetrics();
          // Renewal confirmation on WhatsApp: open the prefilled chat in the
          // same submit handler (a user gesture, so it is not blocked).
          // If the popup is blocked, the modal below carries the link.
          if (result && result.whatsapp && result.whatsapp.url) {
            window.open(result.whatsapp.url, '_blank');
            this.openModal(
              'Membership renewed — send the confirmation',
              '<p style="font-size:14px;line-height:1.6;color:#334155;">WhatsApp should have opened with the renewal message and invoice link. If it did not open, tap below.</p>' +
                '<a href="' +
                this.escapeHtml(result.whatsapp.url) +
                '" target="_blank" rel="noopener" style="display:block;margin-top:14px;padding:11px;background:#25d366;color:#ffffff;border-radius:8px;font-weight:600;font-size:14px;text-align:center;text-decoration:none;">Send on WhatsApp</a>'
            );
          }
        } catch (err) {
          errBox.textContent = err.message;
          errBox.style.display = 'block';
          btn.disabled = false;
          btn.textContent = 'Confirm Renewal & Generate Invoice';
        }
      });
    }

    setTrend(id, value, suffix) {
      const el = document.getElementById(id);
      if (!el) return;
      const isPositive = value >= 0;
      el.textContent = (isPositive ? '↑ ' : '↓ ') + Math.abs(value) + suffix;
    }

    renderHeader(dashboard) {
      const timeStr = new Date(dashboard.updated_at || Date.now()).toLocaleTimeString([], {
        hour: '2-digit',
        minute: '2-digit'
      });
      const firstBranch = Array.isArray(dashboard.branches) ? dashboard.branches.at(0) : null;
      const branchName = (firstBranch && firstBranch.name) || 'Main Branch';
      const ownerName = (dashboard.owner && dashboard.owner.name) || 'Club Owner';
      const initials = ownerName
        .split(' ')
        .map((n) => n.charAt(0) || '')
        .join('')
        .toUpperCase()
        .slice(0, 2);

      this.setText('club-updated-status', branchName + ' · Updated ' + timeStr);
      this.setText('owner-initials', initials);
    }

    renderKpis(dashboard, expiryAlerts) {
      const kpis = dashboard.kpis || {};
      const monthName = new Date().toLocaleString('default', { month: 'long' });

      this.setText('activeMembersHolder', (kpis.active_members || 0).toLocaleString('en-IN'));
      this.setTrend('activeMembersGrowthHolder', kpis.active_members_growth_pct || 0, '% vs last month');

      this.setText('kpi-revenue-label', monthName + ' revenue');
      this.setText(
        'monthlyRevenueHolder',
        '₹' + (kpis.monthly_revenue || 0).toLocaleString('en-IN', { maximumFractionDigits: 0 })
      );
      this.setTrend('monthlyRevenueGrowthHolder', kpis.monthly_revenue_growth_pct || 0, '% year over year');

      const retRate = kpis.retention_rate !== undefined ? Number(kpis.retention_rate).toFixed(1) : '100.0';
      this.setText('retentionRateHolder', retRate + '%');
      this.setTrend('retentionRateDelHolder', kpis.retention_delta_pts || 0, ' pts this quarter');

      this.setText('kpi-at-risk-count', ((expiryAlerts && expiryAlerts.count) || 0).toString());
    }

    hydrateOverviewCards(dashboard, expiryAlerts, retentionAlerts) {
      const kpis = dashboard.kpis || {};
      const firstBranch = Array.isArray(dashboard.branches) ? dashboard.branches.at(0) : null;
      const branchName = (firstBranch && firstBranch.name) || 'Main Branch';
      const updatedTime = new Date(dashboard.updated_at || Date.now()).toLocaleTimeString([], {
        hour: '2-digit',
        minute: '2-digit'
      });

      const activeMembers = Number(kpis.active_members || 0);
      const atRiskRenewalsCount = Number((expiryAlerts && expiryAlerts.count) || 0);
      const inactiveRetentionCount = Number((retentionAlerts && retentionAlerts.count) || 0);

      const atRiskEl =
        document.getElementById('kpi-at-risk-count') ||
        this.findCardMetricByHeading('At-risk renewals');
      if (atRiskEl) atRiskEl.textContent = atRiskRenewalsCount.toLocaleString('en-IN');

      const headerStatusEl =
        document.getElementById('club-updated-status') ||
        Array.from(document.querySelectorAll('p, span, div')).find(
          (el) => el.children.length === 0 && /Updated\s+\d{1,2}:\d{2}/i.test(el.textContent)
        );
      if (headerStatusEl) {
        headerStatusEl.textContent = `${branchName} · Updated ${updatedTime}`;
      }

      const retentionHeadingEl =
        document.getElementById('retention-headline') ||
        Array.from(document.querySelectorAll('h1, h2, h3, p')).find((el) =>
          /members have not visited in 14 days/i.test(el.textContent)
        );
      if (retentionHeadingEl) {
        retentionHeadingEl.textContent = `${inactiveRetentionCount} members have not visited in 14 days.`;
      }

      const visits = dashboard.visits || {};
      const todayVisits = Number(visits.today || 0);
      const quarterVisits = Number(visits.last_3_months || 0);

      document.querySelectorAll('p, span, div').forEach((el) => {
        if (el.children.length > 0) return;
        const txt = el.textContent.trim();

        if (/Published to [\d,]+ members/i.test(txt)) {
          el.textContent = txt.replace(
            /Published to [\d,]+ members/i,
            `Published to ${activeMembers.toLocaleString('en-IN')} members`
          );
        } else if (/^\d+\s+registered$/i.test(txt)) {
          el.textContent = `${todayVisits} registered`;
        } else if (/^\d+\s+passes claimed this month$/i.test(txt)) {
          el.textContent = `${quarterVisits} check-ins this quarter`;
        } else if (/^\d+\s+active charts$/i.test(txt)) {
          el.textContent = `${activeMembers} active profiles`;
        }
      });
    }

    findCardMetricByHeading(headingText) {
      const target = headingText.trim().toLowerCase();
      const labelEl = Array.from(document.querySelectorAll('p, span, h3, h4')).find(
        (el) => el.children.length === 0 && el.textContent.trim().toLowerCase() === target
      );
      if (!labelEl || !labelEl.parentElement) return null;

      return Array.from(labelEl.parentElement.querySelectorAll('p, div, span, h2, h3')).find(
        (el) => el !== labelEl && el.children.length === 0 && /^[\d,—\-₹$]+$/.test(el.textContent.trim())
      );
    }
    hydrateMembersPanel(directory) {
      const panel = document.querySelector('[data-owner-panel="members"]');
      if (!panel || !directory) return;

      const kpis = directory.kpis || {};
      const checkedInToday = Number(kpis.checked_in_today || 0);
      const checkinDeltaPct = Number(kpis.checkin_delta_pct || 0);
      const comparedWeekday = kpis.compared_weekday || 'last week';
      const newThisMonth = Number(kpis.new_this_month || 0);
      const completedOnboarding = Number(kpis.completed_onboarding || 0);
      // At-risk = active membership AND no visit in the last 14 days.
      // Computed from the directory, so it never includes members whose
      // membership has expired but whose status label has not flipped yet.
      const cutoff14d = new Date(Date.now() - 14 * 24 * 60 * 60 * 1000);
      const dirMembers = Array.isArray(directory.members) ? directory.members : [];
      const atRiskCount = dirMembers.filter(
        (m) => !this.isMemberExpired(m) && (!m.last_checkin_at || new Date(m.last_checkin_at) < cutoff14d)
      ).length;
      const expiredCount = dirMembers.filter((m) => this.isMemberExpired(m)).length;

      panel.querySelectorAll('p, span, div, h2, h3').forEach((el) => {
        if (el.children.length > 0) return;
        const txt = el.textContent.trim();

        if (txt === '318') {
          el.textContent = checkedInToday.toLocaleString('en-IN');
        } else if (/^[+-]?\d+%\s+vs\s+\w+$/i.test(txt)) {
          const sign = checkinDeltaPct >= 0 ? '+' : '';
          el.textContent = `${sign}${checkinDeltaPct}% vs ${comparedWeekday}`;
        } else if (txt === '74') {
          el.textContent = newThisMonth.toLocaleString('en-IN');
        } else if (/^\d+\s+completed onboarding$/i.test(txt)) {
          el.textContent = `${completedOnboarding} completed onboarding`;
        } else if (txt === '23') {
          el.textContent = atRiskCount.toLocaleString('en-IN');
        }
      });
      const expiredEl = document.getElementById('expired-count');
      if (expiredEl) expiredEl.textContent = expiredCount.toLocaleString('en-IN');
    }

    // Members stat cards: show a clean list of the members behind a card.
    // All lists come from data already loaded on the dashboard - the
    // member directory. No extra fetch.
    showMemberList(kind) {
      const panel = document.getElementById('member-list-panel');
      const rowsEl = document.getElementById('member-list-rows');
      const titleEl = document.getElementById('member-list-title');
      const subEl = document.getElementById('member-list-subtitle');
      if (!panel || !rowsEl || !titleEl || !subEl) return;

      const members = Array.isArray(this.directoryData && this.directoryData.members)
        ? this.directoryData.members
        : [];
      const now = new Date();
      const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate());
      const thisYear = now.getFullYear();
      const thisMonth = now.getMonth();

      let title = '';
      let list = [];
      let detailFor = null;

      if (kind === 'checked-in-today') {
        title = 'Checked in today';
        list = members
          .filter((m) => m.last_checkin_at && new Date(m.last_checkin_at) >= startOfToday)
          .sort((a, b) => new Date(b.last_checkin_at) - new Date(a.last_checkin_at));
        detailFor = (m) => this.formatLastVisit(m.last_checkin_at);
      } else if (kind === 'new-this-month') {
        title = 'New this month';
        list = members
          .filter((m) => {
            if (!m.created_at) return false;
            const d = new Date(m.created_at);
            return d.getFullYear() === thisYear && d.getMonth() === thisMonth;
          })
          .sort((a, b) => new Date(b.created_at) - new Date(a.created_at));
        detailFor = (m) =>
          'Joined ' + new Date(m.created_at).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
      } else if (kind === 'at-risk') {
        title = 'At-risk members';
        // Active membership AND no visit in the last 14 days. Members
        // whose membership has expired are never listed here, even if
        // their status label has not flipped yet.
        const cutoff14d = new Date(Date.now() - 14 * 24 * 60 * 60 * 1000);
        list = members
          .filter((m) => !this.isMemberExpired(m) && (!m.last_checkin_at || new Date(m.last_checkin_at) < cutoff14d))
          .sort((a, b) => {
            const ta = a.last_checkin_at ? new Date(a.last_checkin_at).getTime() : 0;
            const tb = b.last_checkin_at ? new Date(b.last_checkin_at).getTime() : 0;
            return ta - tb;
          });
        detailFor = (m) => m.last_checkin_at ? 'Last visit ' + this.formatLastVisit(m.last_checkin_at) : 'Never visited';
      } else if (kind === 'expired') {
        title = 'Expired members';
        list = members
          .filter((m) => this.isMemberExpired(m))
          .sort((a, b) => {
            const ta = a.expiry_date ? new Date(a.expiry_date).getTime() : 0;
            const tb = b.expiry_date ? new Date(b.expiry_date).getTime() : 0;
            return tb - ta;
          });
        detailFor = (m) => m.expiry_date ? 'Expired ' + this.formatShortDate(m.expiry_date) : 'Expired';
      } else {
        return;
      }

      titleEl.textContent = title;
      subEl.textContent = list.length + (list.length === 1 ? ' member' : ' members');
      if (list.length === 0) {
        rowsEl.innerHTML = '<p class="py-6 text-center text-sm text-muted-foreground">No members in this list.</p>';
      } else {
        rowsEl.innerHTML = list.map((m) => {
          const name = this.escapeHtml(m.full_name || 'Member');
          const code = this.escapeHtml(m.member_code || '');
          const plan = m.plan_name ? this.escapeHtml(m.plan_name) : '';
          const memberId = this.escapeHtml(m._id || '');
          const detail = this.escapeHtml(detailFor(m));
          const photoSpan = `<span class="member-photo inline-flex h-11 w-11 shrink-0 items-center justify-center overflow-hidden rounded-full bg-secondary text-sm font-bold" data-member-id="${memberId}" data-member-name="${name}" data-has-photo="${m.photo_path ? '1' : ''}"></span>`;
          const sub = plan ? `(${code}) \u00b7 ${plan}` : `(${code})`;
          return (
            '<div class="flex items-center gap-3 py-3">' +
            photoSpan +
            '<div class="min-w-0 flex-1">' +
            `<p class="truncate font-semibold">${name}</p>` +
            `<p class="mt-0.5 truncate text-xs text-muted-foreground">${sub}</p>` +
            '</div>' +
            `<p class="shrink-0 text-sm text-muted-foreground">${detail}</p>` +
            '</div>'
          );
        }).join('');
      }

      panel.classList.remove('hidden');
      this.fillMemberPhotos();
      panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }

    hideMemberList() {
      const panel = document.getElementById('member-list-panel');
      if (panel) panel.classList.add('hidden');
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

    renderVisits(visits) {
      if (!visits) return;
      const today = Number(visits.today || 0);
      const last7d = Number(visits.last_7_days || 0);
      const last3m = Number(visits.last_3_months || 0);
      const last6m = Number(visits.last_6_months || 0);
      const maxVisits = Math.max(last6m, 1);

      const calcWidth = (val) => (val > 0 ? Math.max(6, Math.round((val / maxVisits) * 100)) : 0) + '%';

      this.setText('visits-today', today.toLocaleString('en-IN') + ' visits');
      this.setText('visits-7d', last7d.toLocaleString('en-IN') + ' visits');
      this.setText('visits-3m', last3m.toLocaleString('en-IN') + ' visits');
      this.setText('visits-6m', last6m.toLocaleString('en-IN') + ' visits');

      const perfPanel = document.querySelector('[data-owner-panel="performance"]');
      if (!perfPanel) return;

      const labelMap = {
        'today': today,
        'last 7 days': last7d,
        '3 months': last3m,
        '6 months': last6m
      };

      perfPanel.querySelectorAll('p, span, div').forEach((el) => {
        if (el.children.length > 0) return;
        const label = el.textContent.trim().toLowerCase();

        if (Object.hasOwn(labelMap, label)) {
          const val = labelMap[label];
          const rowHeader = el.parentElement;
          const cardSection = rowHeader && rowHeader.parentElement;

          if (rowHeader) {
            const countEl = Array.from(rowHeader.children).find((child) => child !== el);
            if (countEl) {
              countEl.textContent = `${val.toLocaleString('en-IN')} ${val === 1 ? 'visit' : 'visits'}`;
            }
          }

          if (cardSection) {
            // Find the progress bar track inside this specific metric row
            const track = rowHeader.nextElementSibling || cardSection.querySelector('div:not(:first-child)');
            // Grab the innermost leaf bar element inside the track
            const fillBar = track && (track.querySelector('div:empty, span:empty') || track.firstElementChild);
            if (fillBar) {
              fillBar.style.width = calcWidth(val);
            }
          }
        }
      });

      // Visit trend deltas: one pill under each row's bar for the 7d /
      // 3m / 6m rows. No pill on 'today' (the day is incomplete, so any
      // comparison would be wrong most of the morning). Defensive: if
      // the deployed RPC predates the deltas field, nothing is added
      // and the card renders exactly as before.
      const deltas = visits.deltas || {};
      const deltaKeys = {
        'last 7 days': 'last_7_days',
        '3 months': 'last_3_months',
        '6 months': 'last_6_months'
      };
      perfPanel.querySelectorAll('.visit-delta-pill').forEach((el) => el.remove());
      perfPanel.querySelectorAll('p, span, div').forEach((el) => {
        if (el.children.length > 0) return;
        const key = deltaKeys[el.textContent.trim().toLowerCase()];
        if (!key || !deltas[key]) return;
        const rowHeader = el.parentElement;
        const track = rowHeader && rowHeader.nextElementSibling;
        if (!track) return;
        const pill = this.visitDeltaPill(deltas[key]);
        if (pill) track.after(pill);
      });

      const kpis = (this.dashboardData && this.dashboardData.kpis) || {};
      const yoyPct = Number(kpis.yoy_revenue_pct ?? kpis.monthly_revenue_growth_pct ?? 0);
      const currentMonthName = new Date().toLocaleString('default', { month: 'long' });

      perfPanel.querySelectorAll('p, span, div, h2, h3').forEach((el) => {
        if (el.children.length > 0) return;
        const txt = el.textContent.trim();

        if (txt === '12.7%' || /^[+-]?\d+(\.\d+)?%$/.test(txt)) {
          el.textContent = `${yoyPct >= 0 ? '+' : ''}${yoyPct.toFixed(1)}%`;
        } else if (/Revenue growth against .+ last year\.?/i.test(txt)) {
          el.textContent = `Revenue growth against ${currentMonthName} last year.`;
        }
      });
    }

    renderYoYChart(series, monthsLimit) {
      const container = document.getElementById('yoy-chart-bars');
      if (!container) return;

      if (!Array.isArray(series) || series.length === 0) {
        container.innerHTML =
          '<div style="color:#64748b; font-size:13px;">No invoice revenue recorded yet for chart period.</div>';
        return;
      }

      const sliced = series.slice(-monthsLimit);
      const maxRev = Math.max(...sliced.map((d) => d.revenue), 1);
      const monthNames = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

      container.innerHTML = sliced
        .map((pt) => {
          const heightPct = Math.max(10, Math.round((pt.revenue / maxRev) * 100));
          const label = monthNames[(pt.month - 1) % 12];
          return (
            '<div style="display:flex; flex-direction:column; align-items:center; flex:1; height:100%; justify-content:flex-end; gap:6px;">' +
            '<div title="₹' +
            pt.revenue.toLocaleString('en-IN') +
            '" style="width:100%; max-width:36px; height:' +
            heightPct +
            '%; background:#1d4ed8; border-radius:6px 6px 0 0;"></div>' +
            '<span style="font-size:11px; color:#64748b;">' +
            label +
            '</span>' +
            '</div>'
          );
        })
        .join('');
    }

    // One trend pill for a visits row. Returns null when no pill
    // should show (both windows zero). Never renders a +100% style
    // fallback: state 'no_data' (previous window empty) shows grey
    // 'no earlier data' text instead.
    visitDeltaPill(d) {
      const cur = Number(d.current || 0);
      const prev = Number(d.previous || 0);
      const state = String(d.state || '');
      const labelCur = String(d.label_current || '');
      const labelPrev = String(d.label_previous || '');
      const labels = labelCur && labelPrev ? ' \u00b7 ' + labelCur + ' vs ' + labelPrev : '';
      const counts = cur.toLocaleString('en-IN') + ' vs ' + prev.toLocaleString('en-IN');
      let text = null;
      let tone = 'grey';
      if (state === 'no_data') {
        if (cur <= 0) return null;
        text = 'no earlier data' + (labelCur ? ' \u00b7 ' + labelCur : '');
      } else if (state === 'up') {
        tone = 'green';
        text = '\u2191 ' + Math.abs(Number(d.pct || 0)).toFixed(1) + '% \u00b7 ' + counts + labels;
      } else if (state === 'down') {
        tone = 'red';
        text = '\u2193 ' + Math.abs(Number(d.pct || 0)).toFixed(1) + '% \u00b7 ' + counts + labels;
      } else {
        // 'flat': current equals previous (both above zero).
        text = '\u2192 0% \u00b7 ' + counts + labels;
      }
      const pill = document.createElement('div');
      pill.className = 'visit-delta-pill';
      pill.style.display = 'inline-block';
      pill.style.marginTop = '8px';
      pill.style.padding = '3px 10px';
      pill.style.borderRadius = '999px';
      pill.style.fontSize = '12px';
      pill.style.fontWeight = '600';
      pill.style.lineHeight = '1.5';
      if (tone === 'green') {
        pill.style.background = '#dcfce7';
        pill.style.color = '#166534';
      } else if (tone === 'red') {
        pill.style.background = '#fee2e2';
        pill.style.color = '#991b1b';
      } else {
        pill.style.background = '#f1f5f9';
        pill.style.color = '#64748b';
      }
      pill.textContent = text;
      return pill;
    }

    // Monthly visits bar chart, mirroring renderYoYChart: bars with
    // the value on top and the month abbreviation below, 6m/12m
    // toggle. The CURRENT month's bar is solid blue; earlier months
    // are light blue. A zero-visit month still renders as a minimal
    // 10% bar. Empty series shows the same 'no data yet' message
    // style as renderYoYChart.
    renderVisitsMonthlyChart(series, monthsLimit) {
      const container = document.getElementById('visits-monthly-bars');
      if (!container) return;

      if (!Array.isArray(series) || series.length === 0) {
        container.innerHTML =
          '<div style="color:#64748b; font-size:13px;">No visits recorded yet for chart period.</div>';
        return;
      }

      const sliced = series.slice(-monthsLimit);
      const maxVisits = Math.max(...sliced.map((d) => Number(d.visits || 0)), 1);
      const monthNames = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
      const now = new Date();
      const curYear = now.getFullYear();
      const curMonth = now.getMonth() + 1;

      container.innerHTML = sliced
        .map((pt) => {
          const v = Number(pt.visits || 0);
          const heightPct = Math.max(10, Math.round((v / maxVisits) * 100));
          const label = monthNames[(pt.month - 1) % 12];
          const isCurrent = Number(pt.year) === curYear && Number(pt.month) === curMonth;
          const color = isCurrent ? '#1d4ed8' : '#93c5fd';
          return (
            '<div style="display:flex; flex-direction:column; align-items:center; flex:1; height:100%; justify-content:flex-end; gap:6px;">' +
            '<span style="font-size:11px; font-weight:600; color:#334155;">' + v.toLocaleString('en-IN') + '</span>' +
            '<div title="' + v.toLocaleString('en-IN') + ' visits" style="width:100%; max-width:48px; height:' +
            heightPct +
            '%; background:' + color + '; border-radius:6px 6px 0 0;"></div>' +
            '<span style="font-size:11px; color:#64748b;">' +
            label +
            '</span>' +
            '</div>'
          );
        })
        .join('');
    }

    renderExpiringTable(expiryAlerts) {
      const count = (expiryAlerts && expiryAlerts.count) || 0;
      this.setText('expiring-total-badge', 'View all ' + count);

      const membershipsPanel = document.querySelector('[data-owner-panel="memberships"]');
      const tbody =
        document.getElementById('expiring-table-body') ||
        (membershipsPanel && membershipsPanel.querySelector('tbody'));
      if (!tbody) return;

      const list = (expiryAlerts && expiryAlerts.expiring_memberships) || [];
      if (list.length === 0) {
        tbody.innerHTML =
          '<tr><td colspan="4" class="py-4 text-sm text-muted-foreground">No memberships expiring in the next 14 days.</td></tr>';
        return;
      }

      tbody.innerHTML = list
        .map((item) => {
          const daysLeft = Math.max(0, Math.ceil((new Date(item.expiry_date) - new Date()) / 86400000));
          const name = this.escapeHtml((item.member && item.member.full_name) || 'Member');
          const code = this.escapeHtml((item.member && item.member.member_code) || '');
          const memberId = this.escapeHtml((item.member && item.member._id) || '');
          const planName = this.escapeHtml(item.plan_name || 'Standard Plan');

          return (
            '<tr class="border-t border-border">' +
            `<td class="py-3.5 pr-4 font-medium">${name} <span class="text-xs text-muted-foreground">(${code})</span></td>` +
            `<td class="py-3.5 pr-4 text-sm">${planName}</td>` +
            `<td class="py-3.5 pr-4 text-sm text-muted-foreground">In ${daysLeft} day${daysLeft === 1 ? '' : 's'}</td>` +
            `<td class="py-3.5 text-right"><button class="follow-up-btn text-sm font-semibold text-primary hover:underline" data-member-id="${memberId}" data-membership-id="${this.escapeHtml(item._id)}">Follow up</button></td>` +
            '</tr>'
          );
        })
        .join('');
    }

    renderRetention(retentionAlerts) {
const count = (retentionAlerts && retentionAlerts.count) || 0;
this.setText('retention-headline', count + ' members have not visited in 14 days.');
}
renderLatestInvoiceCard(invoices) {
const latest = Array.isArray(invoices) ? invoices.at(0) : null;
if (!latest) {
this.setText('latest-inv-title', 'No invoices recorded yet');
this.setText('latest-inv-meta', 'New member sign-ups generate GST invoices automatically');
this.setText('latest-inv-status', 'Empty');
this.setText('latest-inv-amount', '₹0.00');
return;
}
const firstLine = Array.isArray(latest.line_items) ? latest.line_items.at(0) : null;
const memberName = latest.member?.full_name || 'Member';
const issuedDate = new Date(latest.issued_at).toLocaleDateString('en-IN', {
day: 'numeric',
month: 'short',
year: 'numeric'
});
this.setText('latest-inv-title', memberName + ' · ' + ((firstLine && firstLine.description) || 'Membership'));
this.setText('latest-inv-meta', 'Invoice ' + latest.invoice_number + ' · Issued ' + issuedDate + ' (' + latest.payment_mode + ')');
this.setText('latest-inv-status', latest.status.toUpperCase());
this.setText('latest-inv-amount', '₹' + Number(latest.total_amount || 0).toLocaleString('en-IN', { minimumFractionDigits: 2 }));
}
    renderPlansManager(plans, canEdit) {
      const container = document.getElementById('owner-plans-list');
      if (!container) return;

      // Add-plan button (canEdit = can_manage_billing, the exact
      // permission CMD_CREATE_PLAN requires). Same gate as Edit/Deactivate.
      const addPlanBtnHtml = canEdit
        ? '<button type="button" class="add-plan-btn min-h-11 rounded-lg border border-dashed border-border px-4 text-sm font-semibold text-primary md:col-span-2">+ Add plan</button>'
        : '';

      if (!plans || plans.length === 0) {
        container.innerHTML = '<p class="text-sm text-muted-foreground">No membership plans configured.</p>' + addPlanBtnHtml;
        return;
      }

      const cards = plans
        .map((p) => {
          const badge = p.is_active
            ? '<span class="rounded-full bg-accent px-2.5 py-0.5 text-xs font-semibold text-accent-foreground">Active</span>'
            : '<span class="rounded-full bg-secondary px-2.5 py-0.5 text-xs font-semibold text-muted-foreground">Inactive</span>';

          const actions = canEdit
            ? '<div class="mt-4 flex gap-2">' +
              '<button type="button" class="edit-plan-btn rounded-lg bg-secondary px-3 py-1.5 text-xs font-semibold" data-plan-id="' + this.escapeHtml(p._id) + '">Edit Plan</button>' +
              '<button type="button" class="toggle-plan-btn rounded-lg border border-border px-3 py-1.5 text-xs font-semibold" data-plan-id="' + this.escapeHtml(p._id) + '" data-next-active="' + (!p.is_active) + '">' +
              (p.is_active ? 'Deactivate' : 'Activate') + '</button></div>'
            : '';

          return (
            '<div class="rounded-lg border border-border p-4">' +
            '<div class="flex items-center justify-between gap-2">' +
            '<h4 class="font-semibold">' + this.escapeHtml(p.name) + '</h4>' + badge + '</div>' +
            '<p class="mt-1 text-xl font-bold">₹' + Number(p.price || 0).toLocaleString('en-IN') + ' <span class="text-xs font-normal text-muted-foreground">/ ' + this.escapeHtml(p.duration_type) + '</span></p>' +
            '<p class="mt-2 text-xs text-muted-foreground">PT Sessions: ' + (p.features?.pt_sessions_included ?? 0) + ' · Freeze Days: ' + (p.features?.freeze_days_allowed ?? 0) + '</p>' +
            actions +
            '</div>'
          );
        })
        .join('');
      container.innerHTML = cards + addPlanBtnHtml;
    }
    bindActions() {
      // Members stat cards: tap one to open a clean list of those members.
      document.querySelectorAll('[data-member-list]').forEach((card) => {
        card.addEventListener('click', () => this.showMemberList(card.getAttribute('data-member-list')));
      });
      const memberListClose = document.getElementById('member-list-close');
      if (memberListClose) memberListClose.addEventListener('click', () => this.hideMemberList());
      const findButton = (ids, labelMatch) => {
        for (let i = 0; i < ids.length; i++) {
          const byId = document.getElementById(ids[i]);
          if (byId) return byId;
        }
        const normalizedTarget = labelMatch.replace(/[-_]+/g, ' ').toLowerCase();
        return Array.from(document.querySelectorAll('button, a')).find((el) => {
          const text = el.textContent.replace(/[-_\s]+/g, ' ').trim().toLowerCase();
          return text === normalizedTarget || text.includes(normalizedTarget);
        });
      };

      const bindModalBtn = (ids, label, handler) => {
        const btn = findButton(ids, label);
        if (btn) {
          btn.addEventListener('click', (e) => {
            e.preventDefault();
            handler();
          });
        }
      };

      // 1. Live Club Operations Modals
      bindModalBtn(['owner_manage_events_btn'], 'manage events', () => this.openCreateEventModal());
      bindModalBtn(['owner_manage_offers_btn'], 'manage offers', () => this.openCreateOfferModal());
      bindModalBtn(['owner_manage_notices_btn'], 'manage notices', () => this.openCreateNoticeModal());
      bindModalBtn(['owner_add_diet_chart_btn'], 'add diet chart', () => this.openAssignDietChartModal());
      bindModalBtn(
        ['owner_view_member_charts_btn', 'view-member-charts-btn'],
        'view member charts',
        () => this.openViewDietChartsModal()
      );

      // 2. Remaining placeholder triggers
      const placeholderButtons = [
        { ids: ['owner_add_member_note_btn'], label: 'add member note', log: 'Add member note button pressed' },
        { ids: ['owner_schedule_outreach_btn'], label: 'schedule outreach', log: 'Schedule outreach button pressed' }
      ];

      placeholderButtons.forEach(({ ids, label, log }) => {
        const btn = findButton(ids, label);
        if (btn) {
          btn.addEventListener('click', (e) => {
            e.preventDefault();
            console.log(log, btn);
          });
        }
      });

      // 3. Live "Add member account" button -> Modal + CMD_ADD_MEMBER
      const rawAddMemberBtn = findButton(['owner_add_member_account_btn'], 'add member account');
      if (rawAddMemberBtn) {
        const addMemberBtn = rawAddMemberBtn.cloneNode(true);
        rawAddMemberBtn.replaceWith(addMemberBtn);
        addMemberBtn.addEventListener('click', (e) => {
          e.preventDefault();
          e.stopPropagation();
          this.openAddMemberModal();
        });
      }

      // 4. Live "View invoice" button -> Invoice Details Modal
      const viewInvoiceBtn = findButton(['owner_view_previous_invoice_btn'], 'view invoice');
      if (viewInvoiceBtn) {
        viewInvoiceBtn.addEventListener('click', (e) => {
          e.preventDefault();
          this.openLatestInvoiceModal();
        });
      }

      // 5. Live "Export performance" button -> CSV Download
      const exportPerfBtn = findButton(['owner_export_performance_btn'], 'export performance');
      if (exportPerfBtn) {
        exportPerfBtn.addEventListener('click', (e) => {
          e.preventDefault();
          const v = (this.dashboardData && this.dashboardData.visits) || {};
          const rows = [
            ['Metric Period', 'Total Visits'],
            ['Today', v.today || 0],
            ['Last 7 Days', v.last_7_days || 0],
            ['Last 3 Months', v.last_3_months || 0],
            ['Last 6 Months', v.last_6_months || 0]
          ];
          this.downloadCsv(rows, 'club-performance-visits.csv');
        });
      }

      // 6. Retention CSV export
      const retentionBtn = findButton(
        ['create-followup-btn', 'owner_create_follow_up_list_btn', 'owner_create_followup_list_btn'],
        'create follow up list'
      );
      if (retentionBtn) {
        retentionBtn.addEventListener('click', (e) => {
          e.preventDefault();
          this.exportRetentionCsv(this.retentionData && this.retentionData.at_risk_members);
        });
      }

      // 7. Delegated clicks for Plan Edit, Plan Toggle, and Follow-up / Expired / Renew
      document.addEventListener('click', async (e) => {
        const toggleBtn = e.target.closest('.toggle-plan-btn');
        if (toggleBtn) {
          const planId = toggleBtn.getAttribute('data-plan-id');
          const nextActive = toggleBtn.getAttribute('data-next-active') === 'true';
          toggleBtn.disabled = true;
          try {
            await this.apiCommand('CMD_UPDATE_PLAN', { plan_id: planId, is_active: nextActive });
            await this.loadAllMetrics();
          } catch (err) {
            alert(err.message);
            toggleBtn.disabled = false;
          }
          return;
        }

        const editBtn = e.target.closest('.edit-plan-btn');
        if (editBtn) {
          const planId = editBtn.getAttribute('data-plan-id');
          const plan = this.plansData.find((p) => p._id === planId);
          if (plan) this.openEditPlanModal(plan);
          return;
        }

        const addPlanBtn = e.target.closest('.add-plan-btn');
        if (addPlanBtn) {
          e.preventDefault();
          this.openAddPlanModal();
          return;
        }

        const followUpBtn = e.target.closest('.follow-up-btn');
        if (followUpBtn) {
          e.preventDefault();
          const action = followUpBtn.getAttribute('data-action') || 'followup';
          const memberId = followUpBtn.getAttribute('data-member-id');
          const memberName = followUpBtn.getAttribute('data-member-name') || 'Member';

          if (action === 'expired') {
            this.openExpiredConfirmModal(memberId, memberName);
          } else if (action === 'renew') {
            followUpBtn.dispatchEvent(
              new CustomEvent('renew', { bubbles: true, detail: { memberId, memberName } })
            );
            this.openRenewMemberModal(memberId, memberName);
          } else {
            await this.handleFollowUp(followUpBtn);
          }
        }

        const reissueOtpBtn = e.target.closest('.reissue-otp-btn');
        if (reissueOtpBtn) {
          e.preventDefault();
          this.openReissueOtpModal(
            reissueOtpBtn.getAttribute('data-member-id'),
            reissueOtpBtn.getAttribute('data-member-name') || 'Member'
          );
          return;
        }

        const resendBtn = e.target.closest('[data-resend-message-id]');
        if (resendBtn) {
          e.preventDefault();
          await this.resendMessage(resendBtn.getAttribute('data-resend-message-id'), resendBtn);
          return;
        }
      });

      // 8. YoY Chart toggles (12m / 6m)
          const btn12m = findButton(['btn-12m', 'owner_12m_btn'], '12m');
    const btn6m = findButton(['btn-6m', 'owner_6m_btn'], '6m');
    if (btn12m && btn6m) {
      btn6m.classList.add('active');
      btn12m.classList.remove('active');

      btn6m.addEventListener('click', (e) => {
        e.preventDefault();
        btn6m.classList.add('active');
        btn12m.classList.remove('active');
        this.renderYoYChart(this.dashboardData && this.dashboardData.yoy_chart_series, 6);
      });
      btn12m.addEventListener('click', (e) => {
        e.preventDefault();
        btn12m.classList.add('active');
        btn6m.classList.remove('active');
        this.renderYoYChart(this.dashboardData && this.dashboardData.yoy_chart_series, 12);
      });
    }
      // 8b. Monthly visits chart toggles (12 months / 6 months).
      // Bound by id: the YoY toggle finder matches buttons by text
      // ('6m'/'12m'), so these buttons are labelled '6 months' /
      // '12 months' and bound here directly. No '.active' CSS rule
      // exists in the page (the YoY toggle's class is inert), so the
      // active state is set with inline styles.
      const vmBtn12m = document.getElementById('visits-monthly-12m-btn');
      const vmBtn6m = document.getElementById('visits-monthly-6m-btn');
      if (vmBtn12m && vmBtn6m) {
        const setMonthlyToggle = (activeBtn, inactiveBtn) => {
          activeBtn.style.background = 'var(--secondary)';
          activeBtn.style.color = 'var(--secondary-foreground)';
          inactiveBtn.style.background = 'transparent';
          inactiveBtn.style.color = 'var(--muted-foreground)';
        };
        setMonthlyToggle(vmBtn6m, vmBtn12m);
        vmBtn6m.addEventListener('click', (e) => {
          e.preventDefault();
          setMonthlyToggle(vmBtn6m, vmBtn12m);
          this.renderVisitsMonthlyChart(this.dashboardData && this.dashboardData.visits_monthly_series, 6);
        });
        vmBtn12m.addEventListener('click', (e) => {
          e.preventDefault();
          setMonthlyToggle(vmBtn12m, vmBtn6m);
          this.renderVisitsMonthlyChart(this.dashboardData && this.dashboardData.visits_monthly_series, 12);
        });
      }

      // 9. Expiring Renewals CSV export
      const exportBtn = findButton(['export-btn', 'owner_export_btn'], 'export');
      if (exportBtn) {
        exportBtn.addEventListener('click', () => {
          this.exportCsv(
            this.expiringData && this.expiringData.expiring_memberships,
            'expiring-renewals.csv'
          );
        });
      }

      // 10. Mobile Sidebar Drawer Toggle
      const sidebar = document.getElementById('sidebar');
      const overlay = document.getElementById('sidebar-overlay');
      const openBtn = document.getElementById('open-sidebar-btn');
      const closeBtn = document.getElementById('close-sidebar-btn');

      const toggleSidebar = (isOpen) => {
        if (sidebar) sidebar.classList.toggle('open', isOpen);
        if (overlay) overlay.classList.toggle('open', isOpen);
      };

      if (openBtn) openBtn.addEventListener('click', () => toggleSidebar(true));
      if (closeBtn) closeBtn.addEventListener('click', () => toggleSidebar(false));
      if (overlay) overlay.addEventListener('click', () => toggleSidebar(false));

      // 11. Logout
      const logoutBtn = document.getElementById('logout-btn');
      if (logoutBtn) {
        logoutBtn.addEventListener('click', () => {
          this.logout('./index.html');
        });
      }
      // Header Sign out button (next to Export in the header bar) -
      // same behaviour as the Memberships-panel logout button.
      const headerSignOutBtn = document.getElementById('owner-sign-out-btn');
      if (headerSignOutBtn) {
        headerSignOutBtn.addEventListener('click', () => {
          this.logout('./index.html');
        });
      }
    }

    closeModal() {
      const existing = document.getElementById('pulsefit-dynamic-modal');
      if (existing) existing.remove();
    }
    openModal(title, bodyHtml) {
      this.closeModal();
      const backdrop = document.createElement('div');
      backdrop.id = 'pulsefit-dynamic-modal';
      backdrop.style.cssText =
        'position:fixed;inset:0;background:rgba(15,23,42,0.6);display:flex;align-items:center;justify-content:center;z-index:9999;padding:16px;overflow-y:auto;';
      backdrop.innerHTML =
        '<div style="background:#ffffff;color:#0f172a;border-radius:14px;max-width:460px;width:100%;max-height:90vh;overflow-y:auto;padding:24px;box-shadow:0 25px 50px -12px rgba(0,0,0,0.25);position:relative;">' +
        '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;border-bottom:1px solid #e2e8f0;padding-bottom:12px;">' +
        '<h3 style="font-size:18px;font-weight:700;margin:0;color:#0f172a;">' + this.escapeHtml(title) + '</h3>' +
        '<button type="button" id="pf-modal-close" aria-label="Close" style="background:#f1f5f9;color:#0f172a;border:none;border-radius:8px;width:32px;height:32px;font-size:20px;line-height:1;cursor:pointer;">&times;</button>' +
        '</div>' + bodyHtml + '</div>';

      document.body.appendChild(backdrop);
      document.getElementById('pf-modal-close').addEventListener('click', (e) => {
        e.preventDefault();
        e.stopPropagation();
        this.closeModal();
      });
      backdrop.addEventListener('click', (e) => {
        if (e.target === backdrop) this.closeModal();
      });
    }

    openAddMemberModal() {
      const activePlans = (this.plansData || []).filter((p) => p.is_active);
      const planOptions = activePlans.length
        ? activePlans
            .map((p) => '<option value="' + this.escapeHtml(p._id) + '">' + this.escapeHtml(p.name) + ' (₹' + p.price + ')</option>')
            .join('')
        : '<option value="" disabled selected>No active plans available</option>';

      const branchOptions = (this.branchesData || []).length
        ? this.branchesData
            .map((b) => '<option value="' + this.escapeHtml(b._id) + '">' + this.escapeHtml(b.name) + '</option>')
            .join('')
        : '<option value="" disabled selected>No branches available</option>';

      const fieldStyle =
        'display:block;width:100%;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;margin-top:4px;font-size:14px;background-color:#ffffff;color:#0f172a;appearance:auto;';

      const formHtml =
        '<form id="pf-add-member-form" style="display:grid;gap:12px;">' +
        '<div id="pf-add-member-err" style="display:none;padding:10px;border-radius:8px;background:#fef2f2;color:#b91c1c;font-size:13px;"></div>' +
        '<label style="font-size:13px;font-weight:600;color:#334155;">Full Name<input name="full_name" type="text" required style="' + fieldStyle + '" placeholder="e.g. Kabir Nair"/></label>' +
        '<label style="font-size:13px;font-weight:600;color:#334155;">Email<input name="email" type="email" required style="' + fieldStyle + '" placeholder="kabir@gym.com"/></label>' +
        '<label style="font-size:13px;font-weight:600;color:#334155;">Phone (10 digits)<input name="phone" type="tel" pattern="[0-9]{10}" maxlength="10" required style="' + fieldStyle + '" placeholder="9876543210"/></label>' +
        '<label style="font-size:13px;font-weight:600;color:#334155;">Date of Birth<input name="date_of_birth" type="date" style="' + fieldStyle + '"/><span style="display:block;margin-top:4px;font-size:12px;font-weight:400;color:#64748b;">Optional — needed for phone + date-of-birth password reset.</span></label>' +
        '<div><label style="font-size:13px;font-weight:600;color:#334155;">Profile Photo (optional)<input name="photo" id="pf-add-member-photo" type="file" accept="image/*" style="' + fieldStyle + '"/><span style="display:block;margin-top:4px;font-size:12px;font-weight:400;color:#64748b;">Shown next to the member in the directory. Resized to 200x200 on this device before upload.</span><img id="pf-add-member-photo-preview" alt="Photo preview" style="display:none;margin-top:8px;width:72px;height:72px;border-radius:50%;object-fit:cover;"/></label>' +
        '<div style="display:flex;gap:8px;margin-top:8px;"><button type="button" id="pf-add-member-take-photo" style="padding:10px 14px;background:#0f172a;color:#ffffff;border:none;border-radius:8px;font-weight:600;font-size:13px;cursor:pointer;">Take photo</button><input id="pf-add-member-photo-camera" type="file" accept="image/*" capture="environment" style="display:none;"/></div></div>' +
        '<label style="font-size:13px;font-weight:600;color:#334155;">Initial Password<input name="password" type="password" minlength="6" placeholder="Leave blank for a generated password" style="' + fieldStyle + '"/></label>' +
        '<label style="font-size:13px;font-weight:600;color:#334155;">Membership Plan<select name="plan_id" required style="' + fieldStyle + '">' + planOptions + '</select></label>' +
        '<label style="font-size:13px;font-weight:600;color:#334155;">Home Branch<select name="home_branch_id" required style="' + fieldStyle + '">' + branchOptions + '</select></label>' +
        '<label style="font-size:13px;font-weight:600;color:#334155;">Payment Mode<select name="payment_mode" style="' + fieldStyle + '"><option value="UPI">UPI</option><option value="Card">Card</option><option value="Cash">Cash</option></select></label>' +
        '<button type="submit" id="pf-add-member-submit" style="margin-top:8px;padding:11px;background:#1d4ed8;color:#ffffff;border:none;border-radius:8px;font-weight:600;font-size:14px;cursor:pointer;">Create Member & Generate Invoice</button>' +
        '</form>';

      this.openModal('Add Member Account', formHtml);

      // Profile photo (migration 009): live preview of the chosen file.
      // The file picker and the camera share one handler and one
      // last-chosen file, so the submit path is identical for both.
      // On desktop the camera input falls back to a file picker.
      const photoInput = document.getElementById('pf-add-member-photo');
      const cameraInput = document.getElementById('pf-add-member-photo-camera');
      const takePhotoBtn = document.getElementById('pf-add-member-take-photo');
      let lastPhotoFile = null;
      const updateAddMemberPhotoPreview = (file) => {
        lastPhotoFile = file || null;
        const preview = document.getElementById('pf-add-member-photo-preview');
        if (!preview) return;
        if (!file) {
          preview.style.display = 'none';
          preview.removeAttribute('src');
          return;
        }
        preview.src = URL.createObjectURL(file);
        preview.style.display = 'block';
      };
      if (photoInput) {
        photoInput.addEventListener('change', () => {
          updateAddMemberPhotoPreview(photoInput.files && photoInput.files[0]);
        });
      }
      if (cameraInput) {
        cameraInput.addEventListener('change', () => {
          updateAddMemberPhotoPreview(cameraInput.files && cameraInput.files[0]);
        });
      }
      if (takePhotoBtn && cameraInput) {
        takePhotoBtn.addEventListener('click', (e) => {
          e.preventDefault();
          cameraInput.click();
        });
      }

      const form = document.getElementById('pf-add-member-form');
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        e.stopPropagation();

        const btn = document.getElementById('pf-add-member-submit');
        const errBox = document.getElementById('pf-add-member-err');
        errBox.style.display = 'none';
        btn.disabled = true;
        btn.textContent = 'Creating...';

        const fd = new FormData(form);
        const params = Object.fromEntries(fd.entries());
        // H2: a blank Initial Password sends NO password field — the
        // server generates a random temporary password (forced change
        // on first login). Only a typed password is sent.
        if (!params.password) delete params.password;
        // Same treatment for an optional Date of Birth: a blank field
        // sends nothing, so registration never blocks on it. A member
        // without a DOB simply cannot use phone + DOB forgot-password
        // until one is set (see the helper text on the field).
        if (!params.date_of_birth) delete params.date_of_birth;
        // Profile photo (migration 009): a File is never sent to the
        // command — resize it on this device and send base64 instead.
        // The server writes `<member_id>.jpg` and stores the encrypted
        // path. A resize failure aborts the submit with the error shown
        // (the member is not created half-registered).
        delete params.photo;
        const photoFile = lastPhotoFile;
        if (photoFile) {
          try {
            const blob = await window.PulseFit.resizeMemberPhoto(photoFile);
            params.photo_data = await window.PulseFit.blobToBase64(blob);
          } catch (err) {
            errBox.textContent = err.message || 'Photo upload failed.';
            errBox.style.display = 'block';
            btn.disabled = false;
            btn.textContent = 'Create Member & Generate Invoice';
            return;
          }
        }

        try {
          const result = await this.apiCommand('CMD_ADD_MEMBER', params);
          this.closeModal();
          await this.loadAllMetrics();
          // The photo write can fail after registration succeeds — the
          // member exists either way, so say so plainly.
          const photoNote = result && result.photo_error
            ? '<p style="font-size:13px;line-height:1.5;color:#b91c1c;margin:14px 0 0;">The profile photo was not attached (' +
              this.escapeHtml(result.photo_error) +
              '). Use "Change photo" in the member profile (View members) to add it.</p>'
            : '';
          // Registration confirmation on WhatsApp: open the prefilled chat in
          // the same submit handler (a user gesture, so it is not blocked).
          // If the popup is blocked, the modal below carries the link.
          if (result && result.whatsapp && result.whatsapp.url) {
            window.open(result.whatsapp.url, '_blank');
            this.openModal(
              'Member registered — send the confirmation',
              '<p style="font-size:14px;line-height:1.6;color:#334155;">WhatsApp should have opened with the welcome message and invoice link for <strong>' +
                this.escapeHtml(result.member_code || '') +
                '</strong>. If it did not open, tap below.</p>' +
                '<a href="' +
                this.escapeHtml(result.whatsapp.url) +
                '" target="_blank" rel="noopener" style="display:block;margin-top:14px;padding:11px;background:#25d366;color:#ffffff;border-radius:8px;font-weight:600;font-size:14px;text-align:center;text-decoration:none;">Send on WhatsApp</a>' + photoNote
            );
          }
        } catch (err) {
          errBox.textContent = err.message;
          errBox.style.display = 'block';
          btn.disabled = false;
          btn.textContent = 'Create Member & Generate Invoice';
        }
      });
    }
    openEditPlanModal(plan) {
      const fieldStyle =
        'display:block;width:100%;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;margin-top:4px;font-size:14px;background-color:#ffffff;color:#0f172a;';
      const formHtml =
        '<form id="pf-edit-plan-form" style="display:grid;gap:12px;">' +
        '<div id="pf-edit-plan-err" style="display:none;padding:10px;border-radius:8px;background:#fef2f2;color:#b91c1c;font-size:13px;"></div>' +
        '<label style="font-size:13px;font-weight:600;color:#334155;">Plan Name<input name="name" required value="' + this.escapeHtml(plan.name) + '" style="' + fieldStyle + '"/></label>' +
        '<label style="font-size:13px;font-weight:600;color:#334155;">Price (₹)<input name="price" type="number" step="0.01" required value="' + this.escapeHtml(plan.price) + '" style="' + fieldStyle + '"/></label>' +
        '<label style="font-size:13px;font-weight:600;color:#334155;">PT Sessions Included<input name="pt_sessions_included" type="number" value="' + (plan.features?.pt_sessions_included ?? 0) + '" style="' + fieldStyle + '"/></label>' +
        '<label style="font-size:13px;font-weight:600;color:#334155;">Freeze Days Allowed<input name="freeze_days_allowed" type="number" value="' + (plan.features?.freeze_days_allowed ?? 0) + '" style="' + fieldStyle + '"/></label>' +
        '<button type="submit" id="pf-edit-plan-submit" style="margin-top:8px;padding:11px;background:#1d4ed8;color:#ffffff;border:none;border-radius:8px;font-weight:600;font-size:14px;cursor:pointer;">Save Plan Changes</button>' +
        '</form>';

      this.openModal('Edit Membership Plan', formHtml);

      document.getElementById('pf-edit-plan-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        e.stopPropagation();
        const btn = document.getElementById('pf-edit-plan-submit');
        const errBox = document.getElementById('pf-edit-plan-err');
        errBox.style.display = 'none';
        btn.disabled = true;
        btn.textContent = 'Saving...';

        const fd = new FormData(e.target);
        try {
          await this.apiCommand('CMD_UPDATE_PLAN', {
            plan_id: plan._id,
            name: fd.get('name'),
            price: parseFloat(fd.get('price')),
            pt_sessions_included: parseInt(fd.get('pt_sessions_included'), 10),
            freeze_days_allowed: parseInt(fd.get('freeze_days_allowed'), 10),
            multi_branch_access: Boolean(plan.features?.multi_branch_access)
          });
          this.closeModal();
          await this.loadAllMetrics();
        } catch (err) {
          errBox.textContent = err.message;
          errBox.style.display = 'block';
          btn.disabled = false;
          btn.textContent = 'Save Plan Changes';
        }
      });
    }



    openAddPlanModal() {
      const fieldStyle =
        'display:block;width:100%;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;margin-top:4px;font-size:14px;background-color:#ffffff;color:#0f172a;';
      const formHtml =
        '<form id="pf-add-plan-form" style="display:grid;gap:12px;">' +
        '<div id="pf-add-plan-err" style="display:none;padding:10px;border-radius:8px;background:#fef2f2;color:#b91c1c;font-size:13px;"></div>' +
        '<label style="font-size:13px;font-weight:600;color:#334155;">Plan Name<input name="name" required style="' + fieldStyle + '" placeholder="e.g. Monthly Pro"/></label>' +
        '<label style="font-size:13px;font-weight:600;color:#334155;">Duration<select name="duration_type" required style="' + fieldStyle + '"><option value="monthly">Monthly</option><option value="quarterly">Quarterly</option><option value="half_yearly">Half-Yearly</option><option value="annual">Annual</option></select></label>' +
        '<label style="font-size:13px;font-weight:600;color:#334155;">Price (Rs)<input name="price" type="number" step="0.01" min="0" required style="' + fieldStyle + '" placeholder="1000"/></label>' +
        '<label style="font-size:13px;font-weight:600;color:#334155;">PT Sessions Included<input name="pt_sessions_included" type="number" min="0" value="0" style="' + fieldStyle + '"/></label>' +
        '<label style="font-size:13px;font-weight:600;color:#334155;">Freeze Days Allowed<input name="freeze_days_allowed" type="number" min="0" value="0" style="' + fieldStyle + '"/></label>' +
        '<label style="font-size:13px;font-weight:600;color:#334155;display:flex;align-items:center;gap:8px;"><input name="multi_branch_access" type="checkbox" style="width:16px;height:16px;"/>Multi-branch access</label>' +
        '<label style="font-size:13px;font-weight:600;color:#334155;display:flex;align-items:center;gap:8px;"><input name="is_active" type="checkbox" checked style="width:16px;height:16px;"/>Active</label>' +
        '<button type="submit" id="pf-add-plan-submit" style="margin-top:8px;padding:11px;background:#1d4ed8;color:#ffffff;border:none;border-radius:8px;font-weight:600;font-size:14px;cursor:pointer;">Add Plan</button>' +
        '</form>';

      this.openModal('Add Membership Plan', formHtml);

      document.getElementById('pf-add-plan-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        e.stopPropagation();
        const btn = document.getElementById('pf-add-plan-submit');
        const errBox = document.getElementById('pf-add-plan-err');
        errBox.style.display = 'none';
        btn.disabled = true;
        btn.textContent = 'Adding...';

        const fd = new FormData(e.target);
        try {
          await window.PulseFit.createPlan({
            name: fd.get('name'),
            duration_type: fd.get('duration_type'),
            price: parseFloat(fd.get('price')),
            pt_sessions_included: parseInt(fd.get('pt_sessions_included'), 10),
            freeze_days_allowed: parseInt(fd.get('freeze_days_allowed'), 10),
            multi_branch_access: fd.get('multi_branch_access') === 'on',
            is_active: fd.get('is_active') === 'on'
          });
          this.closeModal();
          await this.loadAllMetrics();
        } catch (err) {
          errBox.textContent = err.message;
          errBox.style.display = 'block';
          btn.disabled = false;
          btn.textContent = 'Add Plan';
        }
      });
    }

    openLatestInvoiceModal() {
      const inv = Array.isArray(this.invoicesData) ? this.invoicesData.at(0) : null;
      if (!inv) {
        alert('No invoice available to display.');
        return;
      }

      const html =
        '<div style="font-size:14px;display:grid;gap:8px;color:#0f172a;">' +
        '<div><strong>Invoice #:</strong> ' + this.escapeHtml(inv.invoice_number) + '</div>' +
        '<div><strong>Member:</strong> ' + this.escapeHtml(inv.member?.full_name || 'Member') + ' (' + this.escapeHtml(inv.member?.member_code || '') + ')</div>' +
        '<div><strong>Payment Mode:</strong> ' + this.escapeHtml(inv.payment_mode) + '</div>' +
        '<div><strong>Subtotal:</strong> ₹' + Number(inv.subtotal || 0).toFixed(2) + '</div>' +
        '<div><strong>GST (18%):</strong> ₹' + Number(inv.tax_amount || 0).toFixed(2) + '</div>' +
        '<div style="font-size:16px;border-top:1px solid #e2e8f0;padding-top:8px;"><strong>Total Paid:</strong> ₹' + Number(inv.total_amount || 0).toFixed(2) + '</div>' +
        '</div>';

      this.openModal('Invoice Summary', html);
    }

    async handleFollowUp(btn) {
      btn.disabled = true;
      btn.textContent = 'Sending...';
      try {
        await this.apiCommand('CMD_LOG_EXPIRY_REMINDER', {
          member_id: btn.getAttribute('data-member-id'),
          membership_id: btn.getAttribute('data-membership-id'),
          channel: 'whatsapp',
          delivery_status: 'sent',
          follow_up_outcome: 'contacted',
          notes: 'Renewal reminder triggered from Owner Console',
          trigger_window: '14_days'
        });

        // Transition button state & label to "Renew"
        btn.disabled = false;
        btn.textContent = 'Renew';
        btn.setAttribute('data-action', 'renew');
        btn.classList.remove('text-primary');
        btn.classList.add('text-emerald-700');
      } catch (err) {
        btn.disabled = false;
        btn.textContent = 'Retry';
        alert(err.message);
      }
    }

    openExpiredConfirmModal(memberId, memberName) {
      const bodyHtml =
        `<div style="display:grid;gap:16px;font-size:14px;color:#334155;">` +
        `<p style="margin:0;"><strong>${this.escapeHtml(memberName)}</strong>'s membership has expired. Would you like to renew their membership now?</p>` +
        `<div style="display:flex;justify-content:flex-end;gap:10px;margin-top:4px;">` +
        `<button type="button" id="pf-expired-back-btn" style="padding:10px 16px;border:1px solid #cbd5e1;background:#ffffff;color:#0f172a;border-radius:8px;font-weight:600;font-size:14px;cursor:pointer;">Go back</button>` +
        `<button type="button" id="pf-expired-proceed-btn" style="padding:10px 16px;border:none;background:#047857;color:#ffffff;border-radius:8px;font-weight:600;font-size:14px;cursor:pointer;">Proceed</button>` +
        `</div>` +
        `</div>`;

      this.openModal('Membership Expired', bodyHtml);

      document.getElementById('pf-expired-back-btn').addEventListener('click', (e) => {
        e.preventDefault();
        this.closeModal();
      });

      document.getElementById('pf-expired-proceed-btn').addEventListener('click', (e) => {
        e.preventDefault();
        e.target.dispatchEvent(
          new CustomEvent('renew', { bubbles: true, detail: { memberId, memberName } })
        );
        this.openRenewMemberModal(memberId, memberName);
      });
    }

    // N1: copy helper for the re-issue OTP result modal (Clipboard API
    // with a textarea fallback for older browsers / non-secure contexts).
    copyTextToClipboard(text) {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        return navigator.clipboard.writeText(text);
      }
      return new Promise((resolve, reject) => {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        try {
          const ok = document.execCommand('copy');
          document.body.removeChild(ta);
          if (ok) resolve();
          else reject(new Error('Copy failed'));
        } catch (e) {
          document.body.removeChild(ta);
          reject(e);
        }
      });
    }

    // N1: re-issue a member's registration (login) OTP. Confirm-then-call
    // modal, following the openExpiredConfirmModal shape: a confirm step
    // (the old OTP stops working; the new one is valid for 7 days), then
    // CMD_REISSUE_MEMBER_OTP via window.PulseFit.reissueMemberOtp(). On
    // success a result modal shows the fresh OTP + its expiry with Copy
    // buttons, so the owner can paste it into WhatsApp (the command
    // returns no prefilled WhatsApp link). Errors (member not found,
    // rate-limited) stay in this modal's error box, renew-modal style.
    openReissueOtpModal(memberId, memberName) {
      const bodyHtml =
        `<div style="display:grid;gap:16px;font-size:14px;color:#334155;">` +
        `<div id="pf-reissue-otp-err" style="display:none;padding:10px;border-radius:8px;background:#fef2f2;color:#b91c1c;font-size:13px;"></div>` +
        `<p style="margin:0;">This issues a new login OTP for <strong>${this.escapeHtml(memberName)}</strong>. The OTP is valid for 7 days, and the previous OTP stops working as soon as the new one is issued.</p>` +
        `<div style="display:flex;justify-content:flex-end;gap:10px;margin-top:4px;">` +
        `<button type="button" id="pf-reissue-otp-back-btn" style="padding:10px 16px;border:1px solid #cbd5e1;background:#ffffff;color:#0f172a;border-radius:8px;font-weight:600;font-size:14px;cursor:pointer;">Go back</button>` +
        `<button type="button" id="pf-reissue-otp-confirm-btn" style="padding:10px 16px;border:none;background:#047857;color:#ffffff;border-radius:8px;font-weight:600;font-size:14px;cursor:pointer;">Re-issue OTP</button>` +
        `</div>` +
        `</div>`;

      this.openModal('Re-issue login OTP', bodyHtml);

      document.getElementById('pf-reissue-otp-back-btn').addEventListener('click', (e) => {
        e.preventDefault();
        this.closeModal();
      });

      document.getElementById('pf-reissue-otp-confirm-btn').addEventListener('click', async (e) => {
        e.preventDefault();
        const btn = document.getElementById('pf-reissue-otp-confirm-btn');
        const errBox = document.getElementById('pf-reissue-otp-err');
        errBox.style.display = 'none';
        btn.disabled = true;
        btn.textContent = 'Issuing...';
        try {
          const result = await window.PulseFit.reissueMemberOtp(memberId);
          const otp = (result && result.otp) || '';
          const expiresAt = result && result.otp_expires_at ? new Date(result.otp_expires_at) : null;
          const expiryText = expiresAt && !isNaN(expiresAt)
            ? expiresAt.toLocaleString('en-IN', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' })
            : 'in 7 days';
          const daysLeft = expiresAt && !isNaN(expiresAt)
            ? Math.max(1, Math.ceil((expiresAt - Date.now()) / 86400000))
            : 7;
          const waText =
            'Hi ' + memberName + ', your new PulseFit login OTP is ' + otp + '.' +
            ' It is valid until ' + expiryText + '.' +
            ' Sign in with this OTP, then set a new password.';
          this.closeModal();
          this.openModal(
            'New login OTP issued',
            '<div style="display:grid;gap:14px;font-size:14px;color:#334155;">' +
            '<p style="margin:0;">Share this OTP with <strong>' + this.escapeHtml(memberName) + '</strong> on WhatsApp. The previous OTP no longer works.</p>' +
            '<div><p style="margin:0 0 6px;font-size:13px;font-weight:600;color:#334155;">Login OTP</p>' +
            '<div style="display:flex;gap:8px;align-items:stretch;">' +
            '<code id="pf-reissue-otp-value" style="flex:1;padding:12px;border:1px solid #cbd5e1;border-radius:8px;background:#f8fafc;font-size:20px;font-weight:700;letter-spacing:2px;text-align:center;color:#0f172a;overflow-wrap:anywhere;">' + this.escapeHtml(otp) + '</code>' +
            '<button type="button" id="pf-copy-otp-btn" style="padding:10px 14px;border:1px solid #cbd5e1;background:#ffffff;color:#0f172a;border-radius:8px;font-weight:600;font-size:13px;cursor:pointer;white-space:nowrap;">Copy OTP</button>' +
            '</div></div>' +
            '<p style="margin:0;font-size:13px;color:#475569;">Valid for ' + daysLeft + ' day' + (daysLeft === 1 ? '' : 's') + ', until <strong>' + this.escapeHtml(expiryText) + '</strong>.</p>' +
            '<button type="button" id="pf-copy-wa-btn" style="padding:11px;background:#25d366;color:#ffffff;border:none;border-radius:8px;font-weight:600;font-size:14px;cursor:pointer;">Copy WhatsApp message</button>' +
            '</div>'
          );
          const armCopy = (btnId, text, doneLabel) => {
            const copyBtn = document.getElementById(btnId);
            if (!copyBtn) return;
            copyBtn.addEventListener('click', async () => {
              const original = copyBtn.textContent;
              try {
                await this.copyTextToClipboard(text);
                copyBtn.textContent = doneLabel;
              } catch (err) {
                copyBtn.textContent = 'Copy failed — select the text manually';
              }
              setTimeout(() => { copyBtn.textContent = original; }, 2000);
            });
          };
          armCopy('pf-copy-otp-btn', otp, 'Copied!');
          armCopy('pf-copy-wa-btn', waText, 'Copied!');
        } catch (err) {
          errBox.textContent = err.message;
          errBox.style.display = 'block';
          btn.disabled = false;
          btn.textContent = 'Re-issue OTP';
        }
      });
    }

    // Member profile photos (migration 009): fill every .member-photo
    // circle in the directory table. A member with a photo gets the
    // photo bytes as an <img>; without one (or when the load fails) the
    // circle shows the default initials icon. Never throws — photos are
    // decorative. Blob URLs are cached in memory by window.PulseFit,
    // so re-hydrating the table does not re-fetch them.
    fillMemberPhotos() {
      const spans = document.querySelectorAll('.member-photo');
      spans.forEach((span) => {
        // Skip circles already filled (e.g. directory rows) so opening a
        // member list never stacks a second photo into the same circle.
        if (span.querySelector('img')) return;
        const memberId = span.getAttribute('data-member-id') || '';
        const name = span.getAttribute('data-member-name') || 'Member';
        const hasPhoto = span.getAttribute('data-has-photo') === '1';
        const img = document.createElement('img');
        img.alt = name;
        img.style.width = '100%';
        img.style.height = '100%';
        img.style.objectFit = 'cover';
        span.appendChild(img);
        if (!hasPhoto) {
          img.src = window.PulseFit.defaultProfileIcon(name);
          return;
        }
        window.PulseFit.loadMemberPhoto(img, memberId, name);
      });
    }

    // Change a member's profile photo (migration 009): pick a file and
    // save it — resize + base64 + CMD_UPDATE_MEMBER_PHOTO all happen
    // inside window.PulseFit.updateMemberPhoto. Same modal shape as
    // openReissueOtpModal.
    openChangePhotoModal(memberId, memberName) {
      const bodyHtml =
        `<div style="display:grid;gap:16px;font-size:14px;color:#334155;">` +
        `<div id="pf-change-photo-err" style="display:none;padding:10px;border-radius:8px;background:#fef2f2;color:#b91c1c;font-size:13px;"></div>` +
        `<p style="margin:0;">Change the profile photo for <strong>${this.escapeHtml(memberName)}</strong>. The photo is resized to 200x200 on this device before upload.</p>` +
        `<label style="font-size:13px;font-weight:600;color:#334155;">New photo<input id="pf-change-photo-input" type="file" accept="image/*" style="display:block;width:100%;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;margin-top:4px;font-size:14px;background-color:#ffffff;color:#0f172a;"/></label>` +
        `<img id="pf-change-photo-preview" alt="Photo preview" style="display:none;width:96px;height:96px;border-radius:50%;object-fit:cover;"/>` +
        `<div style="display:flex;justify-content:flex-end;gap:10px;margin-top:4px;">` +
        `<button type="button" id="pf-change-photo-back-btn" style="padding:10px 16px;border:1px solid #cbd5e1;background:#ffffff;color:#0f172a;border-radius:8px;font-weight:600;font-size:14px;cursor:pointer;">Go back</button>` +
        `<button type="button" id="pf-change-photo-save-btn" style="padding:10px 16px;border:none;background:#047857;color:#ffffff;border-radius:8px;font-weight:600;font-size:14px;cursor:pointer;">Save photo</button>` +
        `</div>` +
        `</div>`;

      this.openModal('Change profile photo', bodyHtml);

      const input = document.getElementById('pf-change-photo-input');
      const preview = document.getElementById('pf-change-photo-preview');
      input.addEventListener('change', () => {
        const file = input.files && input.files[0];
        if (!file) {
          preview.style.display = 'none';
          preview.removeAttribute('src');
          return;
        }
        preview.src = URL.createObjectURL(file);
        preview.style.display = 'block';
      });

      document.getElementById('pf-change-photo-back-btn').addEventListener('click', (e) => {
        e.preventDefault();
        this.closeModal();
      });

      document.getElementById('pf-change-photo-save-btn').addEventListener('click', async (e) => {
        e.preventDefault();
        const btn = document.getElementById('pf-change-photo-save-btn');
        const errBox = document.getElementById('pf-change-photo-err');
        errBox.style.display = 'none';
        const file = input.files && input.files[0];
        if (!file) {
          errBox.textContent = 'Choose a photo first.';
          errBox.style.display = 'block';
          return;
        }
        btn.disabled = true;
        btn.textContent = 'Saving...';
        try {
          await window.PulseFit.updateMemberPhoto(memberId, file);
          this.closeModal();
          await this.loadAllMetrics();
        } catch (err) {
          errBox.textContent = err.message;
          errBox.style.display = 'block';
          btn.disabled = false;
          btn.textContent = 'Save photo';
        }
      });
    }

    // ------------------------------------------------------------------
    // View Members (data-owner-panel="view-members")
    // ------------------------------------------------------------------
    // Lists every member the caller can see (active AND expired) from
    // the existing directory RPC, re-fetched at the 200-row cap when
    // the view opens. Photos are lazy-loaded: only rows actually
    // visible on screen fetch a photo (IntersectionObserver), and the
    // in-memory blob cache from supabase-client.js means a row
    // re-rendered after scrolling back does not fetch again.
    async openViewMembers() {
      if (this.viewMembersLoading) return;
      this.viewMembersLoading = true;
      try {
        const [directory, allMembers] = await Promise.all([
          this.apiQuery('Q_MEMBER_DIRECTORY', { limit: 200 }),
          this.apiQuery('Q_ALL_MEMBERS', { limit: 200 })
        ]);
        const rows = Array.isArray(directory && directory.members) ? directory.members : [];
        this.viewMembersRows = rows;
        this.viewMembersCapped = rows.length >= 200;
        // joined_at is NOT in the directory rows — join it from
        // q_all_members (existing RPC, same branch scope and
        // can_view_demographics check; no new RPC).
        this.viewMembersJoined = {};
        (Array.isArray(allMembers) ? allMembers : []).forEach((m) => {
          if (m && m._id) this.viewMembersJoined[m._id] = m.joined_at || '';
        });
        this.viewMembersOpenId = null;
        this.renderViewMembers();
      } catch (err) {
        const listEl = document.getElementById('vm-list');
        if (listEl) {
          listEl.innerHTML =
            '<p class="text-sm text-muted-foreground">Could not load members: ' +
            this.escapeHtml(err.message) + '</p>';
        }
      } finally {
        this.viewMembersLoading = false;
      }
    }

    isMemberExpired(m) {
      const now = new Date();
      return (
        (m.membership_status && m.membership_status === 'expired') ||
        (m.expiry_date && new Date(m.expiry_date) <= now)
      );
    }

    viewMembersFilteredRows() {
      const rows = this.viewMembersRows || [];
      if (this.viewMembersFilter === 'active') return rows.filter((m) => !this.isMemberExpired(m));
      if (this.viewMembersFilter === 'expired') return rows.filter((m) => this.isMemberExpired(m));
      return rows;
    }

    formatShortDate(dateVal) {
      if (!dateVal) return '—';
      const dt = new Date(dateVal);
      if (isNaN(dt)) return '—';
      return dt.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
    }

    renderViewMembers() {
      const listEl = document.getElementById('vm-list');
      const profileEl = document.getElementById('vm-profile');
      const filtersEl = document.getElementById('vm-filters');
      const noteEl = document.getElementById('vm-count-note');
      if (!listEl || !profileEl) return;

      if (filtersEl) {
        filtersEl.querySelectorAll('.vm-filter-btn').forEach((btn) => {
          const active = btn.getAttribute('data-vm-filter') === this.viewMembersFilter;
          btn.className =
            'vm-filter-btn min-h-11 rounded-full border px-4 text-sm font-semibold ' +
            (active
              ? 'border-border bg-secondary text-secondary-foreground'
              : 'border-border bg-card text-muted-foreground');
        });
      }

      const rows = this.viewMembersRows || [];
      const filtered = this.viewMembersFilteredRows();
      if (noteEl) {
        noteEl.textContent =
          'Showing ' + filtered.length + ' of ' + rows.length + ' members' +
          (this.viewMembersCapped ? ' — showing the first 200 members.' : '');
      }

      // A profile is open: show it, hide the list and filters.
      if (this.viewMembersOpenId) {
        const member = rows.find((r) => r._id === this.viewMembersOpenId);
        if (member) {
          if (filtersEl) filtersEl.style.display = 'none';
          listEl.style.display = 'none';
          profileEl.classList.remove('hidden');
          profileEl.innerHTML = this.viewMemberProfileHtml(member);
          const img = profileEl.querySelector('.vm-profile-photo img');
          if (img && member.photo_path) {
            window.PulseFit.loadMemberPhoto(img, member._id, member.full_name || 'Member');
          }
          const pdfBtn = profileEl.querySelector('#vm-download-pdf-btn');
          if (pdfBtn) {
            pdfBtn.addEventListener('click', (e) => {
              e.preventDefault();
              this.downloadMemberPdf(member);
            });
          }
          const vmChangePhotoBtn = profileEl.querySelector('#vm-change-photo-btn');
          if (vmChangePhotoBtn) {
            vmChangePhotoBtn.addEventListener('click', (e) => {
              e.preventDefault();
              this.openChangePhotoModal(member._id, member.full_name || 'Member');
            });
          }
          return;
        }
        this.viewMembersOpenId = null;
      }
      if (filtersEl) filtersEl.style.display = '';
      listEl.style.display = '';
      profileEl.classList.add('hidden');

      if (filtered.length === 0) {
        listEl.innerHTML = '<p class="text-sm text-muted-foreground">No members match this filter.</p>';
        return;
      }
      listEl.innerHTML = filtered.map((m) => this.viewMemberRowHtml(m)).join('');
      this.observeViewMemberPhotos();
    }

    viewMemberRowHtml(m) {
      const name = this.escapeHtml(m.full_name || 'Member');
      const code = this.escapeHtml(m.member_code || '');
      const plan = this.escapeHtml(m.plan_name || 'Standard Plan');
      const expired = this.isMemberExpired(m);
      const badge = expired
        ? '<span class="rounded-full border border-red-300 bg-red-50 px-3 py-1 text-xs font-semibold text-red-700">Expired</span>'
        : '<span class="rounded-full bg-accent px-3 py-1 text-xs font-semibold text-accent-foreground">Active</span>';
      const expiry = m.expiry_date ? this.formatShortDate(m.expiry_date) : '—';
      const lastVisit = this.formatLastVisit(m.last_checkin_at);
      const hasPhoto = m.photo_path ? '1' : '';
      const defaultIcon = window.PulseFit.defaultProfileIcon(m.full_name || 'Member');
      return (
        '<button type="button" class="vm-row flex w-full flex-wrap items-center gap-4 rounded-xl border border-border bg-card p-4 text-left hover:bg-secondary/50" data-member-id="' + this.escapeHtml(m._id) + '">' +
        '<span class="vm-photo inline-flex h-11 w-11 shrink-0 items-center justify-center overflow-hidden rounded-full bg-secondary text-sm font-bold"><img class="h-full w-full object-cover" src="' + defaultIcon + '" alt="' + name + '" data-member-id="' + this.escapeHtml(m._id) + '" data-member-name="' + this.escapeHtml(m.full_name || 'Member') + '" data-has-photo="' + hasPhoto + '"></span>' +
        '<span class="min-w-0 flex-1"><span class="block truncate font-semibold">' + name + '</span><span class="block text-xs text-muted-foreground">' + code + '</span></span>' +
        '<span class="text-sm">' + plan + '</span>' +
        badge +
        '<span class="text-sm text-muted-foreground">Expires ' + expiry + '</span>' +
        '<span class="text-sm text-muted-foreground">' + lastVisit + '</span>' +
        '</button>'
      );
    }

    viewMemberProfileHtml(m) {
      const name = this.escapeHtml(m.full_name || 'Member');
      const code = this.escapeHtml(m.member_code || '');
      const plan = this.escapeHtml(m.plan_name || 'Standard Plan');
      const joined = this.viewMembersJoined[m._id] || '';
      const defaultIcon = window.PulseFit.defaultProfileIcon(m.full_name || 'Member');
      const fields = [
        ['Member code', code || '—'],
        ['Phone (last 4)', m.phone_last4 ? this.escapeHtml(m.phone_last4) : '—'],
        ['Member status', this.escapeHtml(m.status || '—')],
        ['Plan', plan],
        ['Membership ID', this.escapeHtml(m.membership_id || '—')],
        ['Membership status', this.escapeHtml(m.membership_status || '—')],
        ['Expiry date', m.expiry_date ? this.formatShortDate(m.expiry_date) : '—'],
        ['Joined', joined ? this.formatShortDate(joined) : '—'],
        ['Last check-in', m.last_checkin_at ? this.formatLastVisit(m.last_checkin_at) : 'Never']
      ];
      return (
        '<div class="flex flex-wrap items-start gap-5">' +
        '<span class="vm-profile-photo inline-flex h-24 w-24 shrink-0 items-center justify-center overflow-hidden rounded-full bg-secondary text-2xl font-bold"><img class="h-full w-full object-cover" src="' + defaultIcon + '" alt="' + name + '"></span>' +
        '<div class="min-w-0 flex-1">' +
        '<h3 class="font-heading text-xl font-bold">' + name + '</h3>' +
        '<p class="text-sm text-muted-foreground">' + code + ' · ' + plan + '</p>' +
        '<dl class="mt-4 grid gap-x-6 gap-y-3 sm:grid-cols-2">' +
        fields
          .map(
            ([label, value]) =>
              '<div><dt class="text-xs font-medium text-muted-foreground">' + label + '</dt><dd class="mt-0.5 text-sm font-semibold">' + value + '</dd></div>'
          )
          .join('') +
        '</dl>' +
        '<div class="mt-5 flex flex-wrap gap-2">' +
        '<button type="button" id="vm-download-pdf-btn" class="min-h-11 rounded-lg bg-primary px-4 text-sm font-semibold text-primary-foreground"><iconify-icon icon="lucide:download" class="mr-2 align-middle"></iconify-icon>Download PDF</button>' +
        '<button type="button" id="vm-change-photo-btn" class="min-h-11 rounded-lg border border-border bg-card px-4 text-sm font-semibold">Change photo</button>' +
        '</div></div></div>'
      );
    }

    // Lazy photo loading for the list: only rows actually visible (plus
    // a 100px margin) fetch their photo, one authenticated fetch per
    // visible photo; the blob cache in supabase-client.js reuses it.
    // Members without a photo (data-has-photo="") keep the default
    // icon and are never fetched.
    observeViewMemberPhotos() {
      if (this._vmPhotoObserver) this._vmPhotoObserver.disconnect();
      const imgs = document.querySelectorAll('#vm-list .vm-photo img');
      if (!('IntersectionObserver' in window)) {
        imgs.forEach((img) => {
          if (img.getAttribute('data-has-photo') === '1') {
            window.PulseFit.loadMemberPhoto(img, img.getAttribute('data-member-id'), img.getAttribute('data-member-name'));
          }
        });
        return;
      }
      this._vmPhotoObserver = new IntersectionObserver((entries) => {
        entries.forEach((entry) => {
          if (!entry.isIntersecting) return;
          const img = entry.target;
          this._vmPhotoObserver.unobserve(img);
          if (img.getAttribute('data-has-photo') !== '1') return;
          window.PulseFit.loadMemberPhoto(img, img.getAttribute('data-member-id'), img.getAttribute('data-member-name'));
        });
      }, { rootMargin: '100px' });
      imgs.forEach((img) => this._vmPhotoObserver.observe(img));
    }

    openViewMemberProfile(memberId) {
      if (!memberId) return;
      this.viewMembersOpenId = memberId;
      this.renderViewMembers();
    }

    // Two-level back: profile open → back to the list; list → back to
    // the Members tab.
    handleViewMembersBack() {
      if (this.viewMembersOpenId) {
        this.viewMembersOpenId = null;
        this.renderViewMembers();
        return;
      }
      this.selectOwnerTab('members');
    }

    // Download a PDF of ONLY the selected member (View Members profile).
    // jsPDF UMD (window.jspdf.jsPDF) is loaded in owner_dashboard.html;
    // if it failed to load, say so in a modal instead of failing
    // silently. The photo comes from the in-memory blob cache
    // (blob -> data URL) when available and is omitted otherwise -
    // the PDF never blocks on the photo.
    async downloadMemberPdf(member) {
      if (!member) return;
      if (!window.jspdf || !window.jspdf.jsPDF) {
        this.openModal(
          'PDF not available',
          '<p style="font-size:14px;line-height:1.6;color:#334155;">The PDF library did not load. Check your connection and reload the dashboard, then try again.</p>'
        );
        return;
      }
      const name = member.full_name || 'Member';
      const code = String(member.member_code || '').replace(/[^A-Za-z0-9_-]/g, '') || 'member';
      let photoDataUrl = null;
      try {
        const blobUrl = await window.PulseFit.memberPhotoBlob(member._id);
        if (blobUrl) {
          const res = await fetch(blobUrl);
          const blob = await res.blob();
          photoDataUrl = await new Promise((resolve) => {
            const reader = new FileReader();
            reader.onload = () => resolve(String(reader.result || ''));
            reader.onerror = () => resolve(null);
            reader.readAsDataURL(blob);
          });
        }
      } catch (e) {
        photoDataUrl = null;
      }
      try {
        const doc = new window.jspdf.jsPDF({ unit: 'mm', format: 'a4' });
        const joined = this.viewMembersJoined[member._id] || '';
        let y = 18;
        doc.setFont('helvetica', 'bold');
        doc.setFontSize(16);
        doc.text('PulseFit - Member Profile', 14, y);
        y += 8;
        doc.setFont('helvetica', 'normal');
        doc.setFontSize(11);
        doc.text(name, 14, y);
        y += 7;
        if (photoDataUrl) {
          try {
            doc.addImage(photoDataUrl, 'JPEG', 160, 10, 36, 36);
          } catch (e) {
            // A bad image must not block the PDF - continue without it.
          }
        }
        const rows = [
          ['Member code', member.member_code || '-'],
          ['Phone (last 4)', member.phone_last4 || '-'],
          ['Member status', member.status || '-'],
          ['Plan', member.plan_name || 'Standard Plan'],
          ['Membership ID', member.membership_id || '-'],
          ['Membership status', member.membership_status || '-'],
          ['Expiry date', member.expiry_date ? this.formatShortDate(member.expiry_date) : '-'],
          ['Joined', joined ? this.formatShortDate(joined) : '-'],
          ['Last check-in', member.last_checkin_at ? this.formatLastVisit(member.last_checkin_at) : 'Never']
        ];
        rows.forEach(([label, value]) => {
          doc.setFont('helvetica', 'bold');
          doc.text(label + ':', 14, y);
          doc.setFont('helvetica', 'normal');
          doc.text(String(value), 60, y);
          y += 7;
        });
        doc.setFontSize(9);
        doc.setTextColor(100);
        doc.text('Generated ' + new Date().toLocaleString('en-IN'), 14, 282);
        doc.save('PulseFit_' + code + '_profile.pdf');
      } catch (err) {
        this.openModal(
          'PDF not available',
          '<p style="font-size:14px;line-height:1.6;color:#334155;">The PDF could not be generated (' +
            this.escapeHtml(err.message || 'unknown error') +
            '). Please try again.</p>'
        );
      }
    }

    exportCsv(list, filename) {
      const rows = [['Member Name', 'Member Code', 'Plan', 'Phone Last 4', 'Expiry Date']];
      (list || []).forEach((m) => {
        rows.push([
          m.member ? m.member.full_name : '',
          m.member ? m.member.member_code : '',
          m.plan_name || '',
          m.member ? m.member.phone_last4 : '',
          new Date(m.expiry_date).toLocaleDateString()
        ]);
      });
      this.downloadCsv(rows, filename);
    }
    exportRetentionCsv(list) {
      const rows = [['Member Name', 'Member Code', 'Phone Last 4', 'Last Check-in']];
      (list || []).forEach((m) => {
        rows.push([
          m.full_name,
          m.member_code,
          m.phone_last4,
          m.last_checkin_at ? new Date(m.last_checkin_at).toLocaleDateString() : 'Never'
        ]);
      });
      this.downloadCsv(rows, 'pulsefit-retention-list.csv');
    }

    hydrateOperationsCards(ops, dashboard) {
      const activeMembers = Number((dashboard && dashboard.kpis && dashboard.kpis.active_members) || 0);
      const latestEvent = Array.isArray(ops.events) ? ops.events.at(0) : null;
      const latestOffer = Array.isArray(ops.offers) ? ops.offers.at(0) : null;
      const latestNotice = Array.isArray(ops.notices) ? ops.notices.at(0) : null;
      const dietCharts = Array.isArray(ops.dietCharts) ? ops.dietCharts : [];

      const findCardByLabel = (label) => {
        const target = label.toLowerCase();
        const tag = Array.from(document.querySelectorAll('p, span')).find(
          (el) => el.children.length === 0 && el.textContent.trim().toLowerCase() === target
        );
        return tag ? tag.closest('article, section, div.rounded-xl') : null;
      };

      const eventsCard = findCardByLabel('events');
      if (eventsCard && latestEvent) {
        const h3 = eventsCard.querySelector('h3, h4');
        if (h3) h3.textContent = latestEvent.title;
        const sub = h3 && h3.nextElementSibling;
        if (sub) sub.textContent = latestEvent.schedule_text;

        eventsCard.querySelectorAll('p, span, div').forEach((el) => {
          if (el.children.length > 0) return;
          if (/registered/i.test(el.textContent)) {
            el.textContent = `${latestEvent.registered_count} registered`;
          } else if (/capacity/i.test(el.textContent)) {
            el.textContent = `${latestEvent.capacity} capacity`;
          }
        });
      }

      const offersCard = findCardByLabel('offers & promotions');
      if (offersCard && latestOffer) {
        const h3 = offersCard.querySelector('h3, h4');
        if (h3) h3.textContent = latestOffer.title;
        const sub = h3 && h3.nextElementSibling;
        if (sub) sub.textContent = latestOffer.description;

        offersCard.querySelectorAll('p, span, div').forEach((el) => {
          if (el.children.length > 0) return;
          if (/check-ins|claimed/i.test(el.textContent)) {
            el.textContent = `${latestOffer.claims_count} passes claimed`;
          }
        });
      }

      const noticeCard = findCardByLabel('maintenance notice');
      if (noticeCard && latestNotice) {
        const h3 = noticeCard.querySelector('h3, h4');
        if (h3) h3.textContent = latestNotice.title;
        const sub = h3 && h3.nextElementSibling;
        if (sub) {
          sub.textContent = `${latestNotice.schedule_window} · Published to ${activeMembers} members`;
        }
      }

      const dietCard = findCardByLabel('recommended diet charts');
      if (dietCard) {
        dietCard.querySelectorAll('p, span, div').forEach((el) => {
          if (el.children.length > 0) return;
          if (/active profiles|active charts/i.test(el.textContent)) {
            el.textContent = `${dietCharts.length} assigned chart${dietCharts.length === 1 ? '' : 's'}`;
          }
        });
      }
    }

    getBranchSelectHtml() {
      return (this.branchesData || [])
        .map((b) => `<option value="${this.escapeHtml(b._id)}">${this.escapeHtml(b.name)}</option>`)
        .join('');
    }

    openCreateEventModal() {
      const style = 'display:block;width:100%;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;margin-top:4px;font-size:14px;';
      const html =
        `<form id="pf-event-form" style="display:grid;gap:12px;">` +
        `<label style="font-size:13px;font-weight:600;">Branch<select name="branch_id" required style="${style}">${this.getBranchSelectHtml()}</select></label>` +
        `<label style="font-size:13px;font-weight:600;">Event Title<input name="title" required placeholder="e.g. HIIT Bootcamp" style="${style}"/></label>` +
        `<label style="font-size:13px;font-weight:600;">Schedule Display<input name="schedule_text" required placeholder="Saturday · 10:00 AM · Studio A" style="${style}"/></label>` +
        `<label style="font-size:13px;font-weight:600;">Event Date<input name="event_date" type="datetime-local" required style="${style}"/></label>` +
        `<label style="font-size:13px;font-weight:600;">Zone<input name="zone" required value="Studio B" style="${style}"/></label>` +
        `<label style="font-size:13px;font-weight:600;">Capacity<input name="capacity" type="number" min="1" required value="20" style="${style}"/></label>` +
        `<button type="submit" style="margin-top:6px;padding:11px;background:#1d4ed8;color:#fff;border:none;border-radius:8px;font-weight:600;cursor:pointer;">Publish Event</button>` +
        `</form>`;

      this.openModal('Create Club Event', html);
      document.getElementById('pf-event-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const params = Object.fromEntries(new FormData(e.target).entries());
        await this.apiCommand('CMD_CREATE_EVENT', params);
        this.closeModal();
        await this.loadAllMetrics();
      });
    }

    openCreateOfferModal() {
      const style = 'display:block;width:100%;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;margin-top:4px;font-size:14px;';
      const html =
        `<form id="pf-offer-form" style="display:grid;gap:12px;">` +
        `<label style="font-size:13px;font-weight:600;">Branch<select name="branch_id" required style="${style}">${this.getBranchSelectHtml()}</select></label>` +
        `<label style="font-size:13px;font-weight:600;">Offer Title<input name="title" required placeholder="e.g. Bring-a-Friend Pass" style="${style}"/></label>` +
        `<label style="font-size:13px;font-weight:600;">Description<input name="description" required placeholder="Available to Annual Pro members" style="${style}"/></label>` +
        `<label style="font-size:13px;font-weight:600;">Eligible Plan<input name="eligible_plan_name" required value="Annual Pro" style="${style}"/></label>` +
        `<label style="font-size:13px;font-weight:600;">Valid Until<input name="valid_until" type="date" required style="${style}"/></label>` +
        `<button type="submit" style="margin-top:6px;padding:11px;background:#1d4ed8;color:#fff;border:none;border-radius:8px;font-weight:600;cursor:pointer;">Launch Offer</button>` +
        `</form>`;

      this.openModal('Create Offer / Promotion', html);
      document.getElementById('pf-offer-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const params = Object.fromEntries(new FormData(e.target).entries());
        await this.apiCommand('CMD_CREATE_OFFER', params);
        this.closeModal();
        await this.loadAllMetrics();
      });
    }

    openCreateNoticeModal() {
      const style = 'display:block;width:100%;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;margin-top:4px;font-size:14px;';
      const html =
        `<form id="pf-notice-form" style="display:grid;gap:12px;">` +
        `<label style="font-size:13px;font-weight:600;">Branch<select name="branch_id" required style="${style}">${this.getBranchSelectHtml()}</select></label>` +
        `<label style="font-size:13px;font-weight:600;">Notice Title<input name="title" required placeholder="e.g. Steam Room Maintenance" style="${style}"/></label>` +
        `<label style="font-size:13px;font-weight:600;">Time Window<input name="schedule_window" required placeholder="Thursday · 2:00–5:00 PM" style="${style}"/></label>` +
        `<label style="font-size:13px;font-weight:600;">Affected Zone<input name="affected_zone" required value="Recovery Zone" style="${style}"/></label>` +
        `<button type="submit" style="margin-top:6px;padding:11px;background:#1d4ed8;color:#fff;border:none;border-radius:8px;font-weight:600;cursor:pointer;">Publish Live Notice</button>` +
        `</form>`;

      this.openModal('Publish Maintenance Notice', html);
      document.getElementById('pf-notice-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const params = Object.fromEntries(new FormData(e.target).entries());
        await this.apiCommand('CMD_CREATE_NOTICE', params);
        this.closeModal();
        await this.loadAllMetrics();
      });
    }

    openAssignDietChartModal() {
      const style = 'display:block;width:100%;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;margin-top:4px;font-size:14px;';
      const members = (this.directoryData && this.directoryData.members) || [];
      const memberOptions = members
        .map((m) => `<option value="${this.escapeHtml(m._id)}">${this.escapeHtml(m.full_name)} (${this.escapeHtml(m.member_code)})</option>`)
        .join('');

      const html =
        `<form id="pf-diet-form" style="display:grid;gap:12px;">` +
        `<label style="font-size:13px;font-weight:600;">Assign to Member<select name="member_id" required style="${style}">${memberOptions}</select></label>` +
        `<label style="font-size:13px;font-weight:600;">Plan Title<input name="title" required placeholder="e.g. Lean Muscle 2200 kcal" style="${style}"/></label>` +
        `<label style="font-size:13px;font-weight:600;">Goal<input name="goal" required value="Strength & Conditioning" style="${style}"/></label>` +
        `<label style="font-size:13px;font-weight:600;">Daily Calories (kcal)<input name="daily_calories" type="number" required value="2200" style="${style}"/></label>` +
        `<label style="font-size:13px;font-weight:600;">Daily Protein Target (g)<input name="protein_g" type="number" required value="140" style="${style}"/></label>` +
        `<label style="font-size:13px;font-weight:600;">Meal Guidance<textarea name="notes" rows="3" required placeholder="Breakfast: Oats & Eggs&#10;Lunch: Chicken/Paneer & Rice" style="${style}"></textarea></label>` +
        `<button type="submit" style="margin-top:6px;padding:11px;background:#1d4ed8;color:#fff;border:none;border-radius:8px;font-weight:600;cursor:pointer;">Assign Diet Chart</button>` +
        `</form>`;
this.openModal('Assign Member Diet Chart', html);
document.getElementById('pf-diet-form').addEventListener('submit', async (e) => {
e.preventDefault();
const params = Object.fromEntries(new FormData(e.target).entries());
await this.apiCommand('CMD_ASSIGN_DIET_CHART', params);
this.closeModal();
await this.loadAllMetrics();
});
}
    openViewDietChartsModal() {
      const charts = (this.operationsData && this.operationsData.dietCharts) || [];
      if (charts.length === 0) {
        this.openModal('Assigned Diet Charts', '<p style="font-size:14px;color:#64748b;">No diet charts assigned yet.</p>');
        return;
      }

      const listHtml = charts
        .map((c) => {
          const chartId = this.escapeHtml(c._id);
          const memberName = this.escapeHtml((c.member && c.member.full_name) || 'Member');
          const memberCode = this.escapeHtml((c.member && c.member.member_code) || '');
          const mealsHtml = (c.meals || [])
            .map((m) => '<li><strong>' + this.escapeHtml(m.meal_time) + ':</strong> ' + this.escapeHtml(m.items) + ' (' + m.protein_g + 'g protein)</li>')
            .join('');

          return (
            '<div class="pf-diet-card" data-chart-id="' + chartId + '" style="border:1px solid #e2e8f0;border-radius:10px;padding:12px;margin-bottom:10px;">' +
            '<div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px;">' +
            '<div>' +
            '<div style="font-weight:700;font-size:15px;">' + this.escapeHtml(c.title) + '</div>' +
            '<div style="font-size:12px;color:#475569;margin-top:2px;">Assigned to: <strong>' + memberName + '</strong> (' + memberCode + ') · ' + c.daily_calories + ' kcal</div>' +
            '</div>' +
            '<button type="button" class="pf-delete-diet-btn" data-chart-id="' + chartId + '" title="Unassign diet chart" aria-label="Unassign diet chart" style="background:#fef2f2;color:#b91c1c;border:1px solid #fecaca;border-radius:6px;width:28px;height:28px;font-size:16px;font-weight:700;line-height:1;cursor:pointer;flex-shrink:0;">&times;</button>' +
            '</div>' +
            '<ul style="margin:8px 0 0 16px;font-size:13px;color:#334155;display:grid;gap:4px;">' + mealsHtml + '</ul>' +
            '</div>'
          );
        })
        .join('');

      this.openModal('Assigned Member Diet Charts', '<div id="pf-diet-charts-list">' + listHtml + '</div>');

      const listContainer = document.getElementById('pf-diet-charts-list');
      if (listContainer) {
        listContainer.addEventListener('click', async (e) => {
          const delBtn = e.target.closest('.pf-delete-diet-btn');
          if (!delBtn) return;

          e.preventDefault();
          const chartId = delBtn.getAttribute('data-chart-id');
          delBtn.disabled = true;
          delBtn.textContent = '…';

          try {
            await this.apiCommand('CMD_DELETE_DIET_CHART', { diet_chart_id: chartId });
            const card = delBtn.closest('.pf-diet-card');
            if (card) card.remove();

            if (this.operationsData && Array.isArray(this.operationsData.dietCharts)) {
              this.operationsData.dietCharts = this.operationsData.dietCharts.filter((c) => c._id !== chartId);
            }
            if (listContainer.children.length === 0) {
              listContainer.innerHTML = '<p style="font-size:14px;color:#64748b;">No diet charts assigned yet.</p>';
            }
            await this.loadAllMetrics();
          } catch (err) {
            delBtn.disabled = false;
            delBtn.innerHTML = '&times;';
            alert(err.message);
          }
        });
      }
    }
}

document.addEventListener('DOMContentLoaded', () => {
new PulseFitOwnerDashboard();
});
})();