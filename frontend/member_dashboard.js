(function () {
  // API access is via window.PulseFit (supabase-client.js) - no local base URL.

  class PulseFitMemberPortal {
    constructor() {
      this.portalData = null;
      this.setupMemberUI();
      this.init();
    }

    // CQRS Read Gateway (was POST /api/query) - now a PostgREST RPC call
    // via the shared helper, which returns the RPC result directly.
    async executeQuery(queryCode, params = {}) {
      return window.PulseFit.query(queryCode, params);
    }

    // CQRS Write Gateway (was POST /api/command) - now the `command`
    // Edge Function via the shared helper. Returns the command result.
    async executeCommand(commandCode, params = {}) {
      return window.PulseFit.command(commandCode, params);
    }

    // REST Helper - routes the old backend paths to their Supabase
    // equivalents via the shared helper (see supabase-client.js).
    async callRest(path, options = {}) {
      if (path === '/auth/me') {
        return { user: await window.PulseFit.currentUser() };
      }
      if (path === '/auth/logout') {
        await window.PulseFit.signOut();
        return {};
      }
      if (path === '/attendance/member-checkin') {
        // Member QR scan: the member is taken from the session JWT.
        const body = options.body ? JSON.parse(options.body) : {};
        return window.PulseFit.qrCheckin(body);
      }
      throw new Error('Unknown REST path: ' + path);
    }

    setupMemberUI() {
      const normalizeTabKey = (raw) => {
        const text = (raw || '').replace(/\s+/g, ' ').trim().toLowerCase();
        if (['my overview', 'overview', 'home'].includes(text)) return 'overview';
        if (['attendance', 'attendance details', 'visits'].includes(text)) return 'attendance';
        if (['my plan', 'plan & billing', 'plan'].includes(text)) return 'plan';
        if (['profile', 'personal data'].includes(text)) return 'profile';
        return text;
      };

      const panels = document.querySelectorAll('.member-panel, [data-member-panel]');
      if (panels.length > 0) this.selectMemberTab('overview');

      document.addEventListener('click', (e) => {
        const navBtn = e.target.closest(
          '.member-tab, [data-member-tab], [data-tab], header nav a, header nav button, nav.fixed a, nav.fixed button'
        );
        if (!navBtn) return;

        const explicitTab =
          navBtn.getAttribute('data-member-tab') ||
          navBtn.getAttribute('data-tab') ||
          (navBtn.getAttribute('href') && navBtn.getAttribute('href').startsWith('#')
            ? navBtn.getAttribute('href').slice(1)
            : null);

        const tabKey = normalizeTabKey(explicitTab || navBtn.textContent);
        if (!['overview', 'attendance', 'plan', 'profile'].includes(tabKey)) return;

        e.preventDefault();
        this.selectMemberTab(tabKey);
      });
    }

    selectMemberTab(tabKey) {
      if (!tabKey) return;
      document.querySelectorAll('.member-panel, [data-member-panel]').forEach((panel) => {
        const panelKey = (panel.getAttribute('data-member-panel') || panel.id || '').toLowerCase();
        const isMatch = panelKey === tabKey || panelKey.includes(tabKey);
        panel.classList.toggle('hidden', !isMatch);
      });

      document.querySelectorAll('.member-tab, [data-member-tab], [data-tab]').forEach((btn) => {
        const btnKey = (btn.getAttribute('data-member-tab') || btn.getAttribute('data-tab') || btn.textContent)
          .trim()
          .toLowerCase();
        const isActive =
          btnKey === tabKey ||
          (tabKey === 'overview' && btnKey === 'home') ||
          (tabKey === 'attendance' && btnKey === 'visits');

        if (btn.classList.contains('flex-col')) {
          btn.className = isActive
            ? 'member-tab flex min-h-11 flex-col items-center justify-center gap-1 text-xs font-semibold text-primary'
            : 'member-tab flex min-h-11 flex-col items-center justify-center gap-1 text-xs text-muted-foreground';
        }
      });
    }
    async init() {
      const user = await this.enforceMemberAuth();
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
      await this.loadPortalData();
      this.bindActions();
    }

    async enforceMemberAuth() {
      try {
        const { user } = await this.callRest('/auth/me', { method: 'GET' });
        if (!user || user.userType !== 'member') {
          window.location.replace('./index.html');
          return null;
        }
        return user;
      } catch (err) {
        window.location.replace('./index.html');
        return null;
      }
    }

        openProfileEditModal() {
      const existing = document.getElementById('pf-profile-modal');
      if (existing) existing.remove();

      const member = (this.portalData && this.portalData.member) || {};
      const fp = member.fitness_profile || {};

      const modal = document.createElement('div');
      modal.id = 'pf-profile-modal';
      modal.className = 'fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs';

      modal.innerHTML = `
        <div class="w-full max-w-md rounded-2xl border border-border bg-card p-6 text-card-foreground shadow-xl">
          <div class="mb-4 flex items-center justify-between">
            <h3 class="text-lg font-bold">Edit Personal Details</h3>
            <button type="button" id="pf-modal-close" class="rounded-lg px-2 py-1 text-sm text-muted-foreground hover:bg-secondary">✕</button>
          </div>
          <form id="pf-profile-form" class="space-y-3">
            <div>
              <label class="mb-1 block text-xs font-medium text-muted-foreground">Full Name</label>
              <input type="text" name="full_name" required value="${member.full_name || ''}"
                class="w-full rounded-lg border border-input bg-background px-3 py-2 text-sm" />
            </div>
            <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label class="mb-1 block text-xs font-medium text-muted-foreground">Email Address</label>
                <input type="email" name="email" required value="${member.email || ''}"
                  class="w-full rounded-lg border border-input bg-background px-3 py-2 text-sm" />
              </div>
              <div>
                <label class="mb-1 block text-xs font-medium text-muted-foreground">Phone Number</label>
                <input type="tel" name="phone" value="${member.phone || ''}" placeholder="9876543210"
                  class="w-full rounded-lg border border-input bg-background px-3 py-2 text-sm" />
              </div>
            </div>
            <div>
              <label class="mb-1 block text-xs font-medium text-muted-foreground">Fitness Goal</label>
              <select name="goal" class="w-full rounded-lg border border-input bg-background px-3 py-2 text-sm">
                ${['Strength & Conditioning', 'Weight Loss', 'Muscle Gain', 'General Fitness', 'Endurance']
                  .map((g) => `<option value="${g}" ${fp.goal === g ? 'selected' : ''}>${g}</option>`)
                  .join('')}
              </select>
            </div>
            <div class="grid grid-cols-2 gap-3">
              <div>
                <label class="mb-1 block text-xs font-medium text-muted-foreground">Height (cm)</label>
                <input type="number" name="height_cm" min="100" max="250" value="${fp.height_cm || 170}"
                  class="w-full rounded-lg border border-input bg-background px-3 py-2 text-sm" />
              </div>
              <div>
                <label class="mb-1 block text-xs font-medium text-muted-foreground">Weight (kg)</label>
                <input type="number" step="0.1" name="weight_kg" min="30" max="250" value="${fp.weight_kg || 65}"
                  class="w-full rounded-lg border border-input bg-background px-3 py-2 text-sm" />
              </div>
              <div>
                <label class="mb-1 block text-xs font-medium text-muted-foreground">Date of Birth</label>
                <input type="date" name="date_of_birth" value="${(fp.date_of_birth || '').slice(0, 10)}"
                  class="w-full rounded-lg border border-input bg-background px-3 py-2 text-sm" />
              </div>
            </div>
            <div class="mt-5 flex justify-end gap-2 pt-2">
              <button type="button" id="pf-modal-cancel"
                class="min-h-10 rounded-lg border border-input px-4 text-sm font-medium hover:bg-secondary">Cancel</button>
              <button type="submit" id="pf-modal-save"
                class="min-h-10 rounded-lg bg-primary px-4 text-sm font-semibold text-primary-foreground">Save Changes</button>
            </div>
          </form>
        </div>
      `;

      document.body.appendChild(modal);

      const closeModal = () => modal.remove();
      modal.querySelector('#pf-modal-close').addEventListener('click', closeModal);
      modal.querySelector('#pf-modal-cancel').addEventListener('click', closeModal);
      modal.addEventListener('click', (e) => {
        if (e.target === modal) closeModal();
      });

      modal.querySelector('#pf-profile-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const saveBtn = modal.querySelector('#pf-modal-save');
        const fd = new FormData(e.target);

        saveBtn.disabled = true;
        saveBtn.textContent = 'Saving...';

        try {
          await this.executeCommand('CMD_UPDATE_MY_PROFILE', {
            full_name: fd.get('full_name'),
            email: fd.get('email'),
            phone: fd.get('phone'),
            goal: fd.get('goal'),
            height_cm: Number(fd.get('height_cm')),
            weight_kg: Number(fd.get('weight_kg')),
            date_of_birth: fd.get('date_of_birth') || undefined
          });
          closeModal();
          await this.loadPortalData();
        } catch (err) {
          alert(err.message);
          saveBtn.disabled = false;
          saveBtn.textContent = 'Save Changes';
        }
      });
    }


    async loadPortalData() {
      try {
        // Fetch unified portal bundle via CQRS Read Gateway
        this.portalData = await this.executeQuery('Q_MEMBER_PORTAL');

        this.renderHomeScreen(this.portalData);
        this.renderVisitsScreen(this.portalData);
        this.renderPlanScreen(this.portalData);
        this.renderProfileScreen(this.portalData);
        this.setMemberPhoto(this.portalData);
      } catch (err) {
        console.error('[Member Portal] CQRS Load Error:', err);
      }
    }
    renderHomeScreen(data) {
      const fullName = (data.member && data.member.full_name) || 'Member';
      const firstName = fullName.split(' ').at(0) || 'Member';
      const branchName = (data.branch && data.branch.name) || 'Gomti Nagar Flagship';

      const hour = new Date().getHours();
      const greeting = hour < 12 ? 'Good morning' : hour < 18 ? 'Good afternoon' : 'Good evening';
      const dateStr = new Date().toLocaleDateString('en-US', {
        weekday: 'long',
        day: 'numeric',
        month: 'long'
      });
            // Find the header subtitle element and insert a responsive mobile-only <br>
      const subtitleEl = Array.from(document.querySelectorAll('p, span, div')).find(
        (el) =>
          el.children.length === 0 &&
          (el.textContent.includes('Tuesday, 18 June') || el.textContent.includes(branchName))
      );

      if (subtitleEl) {
        subtitleEl.innerHTML = `${branchName}<span class="hidden sm:inline"> · </span><br class="sm:hidden" />${dateStr}`;
      }


      // Update ONLY exact leaf text nodes so header typography & bell icon stay untouched
      this.replaceExactText('Tuesday, 18 June', `${branchName} · ${dateStr}`);
      this.replaceExactText('Good morning, Maya', `${greeting}, ${firstName}`);
      this.replaceTextContaining('Good morning', `${greeting}, ${firstName}`);

      const latestLog =
        Array.isArray(data.attendance_logs) && data.attendance_logs.length > 0
          ? data.attendance_logs.at(0)
          : null;

      if (latestLog && latestLog.checkin_at) {
        const dt = new Date(latestLog.checkin_at);
        const dayStr = dt.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
        const timeStr = dt.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        this.replaceLineContaining(
          'Last visit:',
          `Last visit: ${dayStr} at ${timeStr} · ${latestLog.activity_type || 'General Workout'}`
        );
      }

      // 1. Update "This month" Visits Number & Green Bar (preserves large bold font)
      if (data.kpis) {
        this.replaceExactText('12', String(data.kpis.this_month_visits));
        this.replaceLineContaining(
          'reach your monthly goal',
          `${data.kpis.visits_to_goal} visits to reach your monthly goal`
        );

        const monthCard = Array.from(document.querySelectorAll('div, section, article')).find(
          (el) => el.textContent.includes('This month') && el.textContent.includes('reach your monthly goal')
        );
        if (monthCard) {
          const barFill = monthCard.querySelector('[class*="bg-emerald"], [class*="bg-green"], [style*="width"]');
          if (barFill) barFill.style.width = `${data.kpis.goal_pace_pct}%`;
        }
      }

      // 2. Update 7-Day Attendance Streak Circles (matches original pastel green + blue today)
      this.renderStreakCircles(data.attendance_logs || []);

      // 3. Update Events from the database (updates leaf text nodes only — keeps exact font styles)
      const events = Array.isArray(data.events) ? data.events : [];
      if (events.length > 0) {
        const ev1 = events.at(0);
        this.replaceExactText('SAT · 22 JUNE · 9:00 AM', ev1.schedule_text.toUpperCase());
        this.replaceExactText('Strength Foundations', ev1.title);
        this.replaceExactText(
          'Coach-led form clinic · Studio B',
          `${ev1.zone} · ${ev1.registered_count}/${ev1.capacity} spots filled`
        );

        if (events.length > 1) {
          const ev2 = events.at(1);
          this.replaceExactText('WED · 26 JUNE · 6:30 PM', ev2.schedule_text.toUpperCase());
          this.replaceExactText('Member Social Run', ev2.title);
          this.replaceExactText(
            '5K river loop · Meet at reception',
            `${ev2.zone} · ${ev2.registered_count}/${ev2.capacity} spots filled`
          );
        }
      }

      // 4. Update Member Offer from the database
      const offers = Array.isArray(data.offers) ? data.offers : [];
      if (offers.length > 0) {
        const off = offers.at(0);
        this.replaceExactText('Bring a friend, train together.', off.title);
        this.replaceLineContaining('Your guest pass is ready', off.description);
      }

      // 5. Update Maintenance Notice Body ONLY (leaves bold "Maintenance notice" title intact)
      const notices = Array.isArray(data.notices) ? data.notices : [];
      const noticeBody = Array.from(document.querySelectorAll('p, span, div')).find(
        (el) => el.children.length === 0 && el.textContent.includes('The sauna will be unavailable')
      );
      if (noticeBody) {
        noticeBody.textContent =
          notices.length > 0
            ? `${notices.at(0).title}: ${notices.at(0).schedule_window} (${notices.at(0).affected_zone}).`
            : 'All club zones and equipment are operating normally today.';
      }
    }

    renderStreakCircles(logs) {
      const streakCard = Array.from(document.querySelectorAll('div, section, article')).find(
        (el) => el.textContent.includes('Attendance streak') && el.children.length <= 6
      );
      if (!streakCard) return;

      const dayBadges = Array.from(streakCard.querySelectorAll('div, span, button')).filter(
        (el) => el.children.length === 0 && /^\d{1,2}$/.test(el.textContent.trim())
      );
      if (dayBadges.length < 7) return;

      const visitedDates = new Set(
        logs.map((l) => new Date(l.checkin_at).toISOString().slice(0, 10))
      );

      const today = new Date();
      const todayKey = today.toISOString().slice(0, 10);

      // Strip any previously applied bg/text color classes while preserving font, size & shape
      const colorClasses = [
        'bg-emerald-500', 'bg-emerald-500/15', 'bg-emerald-100', 'bg-green-500', 'bg-green-100',
        'bg-primary', 'bg-blue-600', 'bg-muted', 'bg-secondary',
        'text-white', 'text-emerald-600', 'text-emerald-700', 'text-green-700',
        'text-primary-foreground', 'text-muted-foreground', 'text-foreground',
        'ring-2', 'ring-primary'
      ];

      dayBadges.slice(0, 7).forEach((badge, idx) => {
        const d = new Date(today);
        d.setDate(today.getDate() - (6 - idx));
        const key = d.toISOString().slice(0, 10);

        badge.textContent = String(d.getDate());
        badge.title = key;

        const isVisited = visitedDates.has(key);
        const isToday = key === todayKey;

        badge.classList.remove(...colorClasses);
        if (isToday) {
          badge.classList.add('bg-primary', 'text-primary-foreground');
        } else if (isVisited) {
          badge.classList.add('bg-emerald-500/15', 'text-emerald-600');
        } else {
          badge.classList.add('bg-muted', 'text-muted-foreground');
        }
      });
    }


    renderVisitsScreen(data) {
      const kpis = data.kpis;
      if (!kpis) return;

      const currentMonthName = new Date().toLocaleDateString('en-US', { month: 'long' });
      this.replaceLineContaining('challenge', `${currentMonthName} challenge`);
      this.replaceExactText('18 visits', `${kpis.this_quarter_visits} visits`);
      this.replaceExactText('42 visits', `${kpis.this_quarter_visits} visits`);

      const qDelta = kpis.quarter_delta_pct || 0;
      this.replaceLineContaining(
        'vs last quarter',
        `${qDelta >= 0 ? '↑ ' : '↓ '}${Math.abs(qDelta)}% vs last quarter`
      );
      this.replaceExactText('27%', `${kpis.goal_pace_pct}%`);
      this.replaceExactText('87%', `${kpis.goal_pace_pct}%`);
      this.replaceExactText('4 days', `${kpis.best_streak} days`);
      this.replaceExactText('9 days', `${kpis.best_streak} days`);
      this.replaceLineContaining(
        'more visits to hit your goal',
        `${kpis.visits_to_goal} more visits to hit your goal.`
      );

      // 1. Update Goal Pace Blue Progress Bar Width
      const paceCard = Array.from(document.querySelectorAll('div, section')).find(
        (el) => el.textContent.includes('Goal pace') && el.children.length <= 5
      );
      if (paceCard) {
        const barFill = paceCard.querySelector('[class*="bg-primary"], [class*="bg-blue"], [style*="width"]');
        if (barFill) barFill.style.width = `${kpis.goal_pace_pct}%`;
      }

      // 2. Build Full 13-Month Timeline (zero-filling months with 0 visits)
      const pulseMap = new Map();
      (data.monthly_pulse || []).forEach((pt) => {
        pulseMap.set(`${pt.year}-${String(pt.month).padStart(2, '0')}`, pt.visits);
      });

      const now = new Date();
      const series13 = [];
      for (let i = 12; i >= 0; i--) {
        const d = new Date(now.getFullYear(), now.getMonth() - i, 1);
        const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
        const label = d.toLocaleDateString('en-US', { month: 'short', year: 'numeric' });
        series13.push({ key, label, visits: pulseMap.get(key) || 0 });
      }

      // Update range caption to match full 13-month window
      this.replaceExactText(
        'Jun 2024 — Jun 2025',
        `${series13.at(0).label} — ${series13.at(-1).label}`
      );

      // 3. Resize & Color Existing 13 Bars in the Monthly Visits Card
      const chartCard = Array.from(document.querySelectorAll('div, section')).find(
        (el) => el.textContent.includes('Monthly visits') && el.children.length <= 5
      );
      if (chartCard) {
        const barsContainer = Array.from(chartCard.querySelectorAll('div')).find(
          (el) => el.children.length >= 12 && el.children.length <= 14
        );
        if (barsContainer) {
          const bars = Array.from(barsContainer.children);
          const maxVisits = Math.max(...series13.map((s) => s.visits), 1);

          bars.slice(0, 13).forEach((bar, idx) => {
            const pt = series13[idx];
            if (!pt) return;

            const heightPct = pt.visits === 0 ? 8 : Math.max(15, Math.round((pt.visits / maxVisits) * 100));
            bar.style.height = `${heightPct}%`;
            bar.title = `${pt.label}: ${pt.visits} visit${pt.visits === 1 ? '' : 's'}`;

            bar.classList.remove('bg-primary', 'bg-emerald-500', 'bg-muted', 'bg-secondary', 'bg-blue-600', 'bg-green-500');
            if (idx === 12) {
              bar.classList.add('bg-primary'); // Current month in primary blue
            } else if (pt.visits >= 12) {
              bar.classList.add('bg-emerald-500'); // High-consistency months in green
            } else {
              bar.classList.add('bg-muted'); // Low/zero months in muted gray
            }
          });
        }
      }
          this.initChallengeCarousel(kpis, data.attendance_logs || []);
    }
        initChallengeCarousel(kpis, logs) {
      const blueCard = Array.from(document.querySelectorAll('div, section')).find(
        (el) =>
          el.textContent.includes('more visits to hit your goal') &&
          el.className.includes('bg-primary')
      );
      if (!blueCard) return;

      const currentMonth = new Date().toLocaleDateString('en-US', { month: 'long' });
      const totalLogged = logs.length;
      // Live slides combining real database achievements & motivational quotes
      const slides = [
        {
          badge: `${currentMonth} challenge`,
          headline: `${kpis.visits_to_goal} more visits to hit your goal.`,
          subtext: 'You are building a more consistent routine than last month.'
        },
        {
          badge: 'Streak milestone',
          headline: `${kpis.best_streak}-day personal best streak!`,
          subtext:
            kpis.current_streak > 0
              ? `Active streak: ${kpis.current_streak} day${kpis.current_streak === 1 ? '' : 's'} — keep the momentum alive.`
              : 'Check in today to start a fresh consecutive streak.'
        },
        {
          badge: '13-month milestone',
          headline: `${totalLogged} total workouts logged.`,
          subtext: 'Discipline is showing up even when motivation takes a rest.'
        },
        {
          badge: 'Quarterly pace',
          headline: `${kpis.this_quarter_visits} sessions completed this quarter.`,
          subtext: 'Small daily efforts compound into lasting strength.'
        }
      ];

      // Find the text elements inside the blue card without altering their font styles
      const textNodes = Array.from(blueCard.querySelectorAll('p, span, h2, h3, div')).filter(
        (el) => el.children.length === 0 && el.textContent.trim().length > 0 && el.tagName !== 'BUTTON'
      );

      let activeIdx = 0;

      // Ensure relative positioning so the bottom-right arrow sits cleanly
      blueCard.classList.add('relative');

      let nextBtn = document.getElementById('pf-challenge-next-btn');
      if (!nextBtn) {
        nextBtn = document.createElement('button');
        nextBtn.id = 'pf-challenge-next-btn';
        nextBtn.type = 'button';
        nextBtn.title = 'Next achievement or quote';
        nextBtn.className =
          'absolute right-4 bottom-4 flex h-9 w-9 items-center justify-center rounded-full bg-white/20 text-white transition-transform hover:bg-white/30 active:scale-95';
        nextBtn.innerHTML = '<iconify-icon icon="lucide:arrow-right" class="text-base"></iconify-icon>';
        blueCard.appendChild(nextBtn);
      }

      const renderSlide = (idx) => {
        const slide = slides[idx % slides.length];
        if (textNodes.at(0)) textNodes.at(0).textContent = slide.badge;
        if (textNodes.at(1)) textNodes.at(1).textContent = slide.headline;
        if (textNodes.at(2)) textNodes.at(2).textContent = slide.subtext;
      };

      renderSlide(activeIdx);

      nextBtn.onclick = () => {
        activeIdx = (activeIdx + 1) % slides.length;
        renderSlide(activeIdx);
      };
    }
    initChallengeCarousel(kpis, logs) {
      const blueCard = Array.from(document.querySelectorAll('div, section')).find(
        (el) =>
          el.textContent.includes('more visits to hit your goal') &&
          el.className.includes('bg-primary')
      );
      if (!blueCard) return;

      const currentMonth = new Date().toLocaleDateString('en-US', { month: 'long' });
      const totalLogged = logs.length;

      const slides = [
        {
          icon: 'lucide:trophy',
          badge: `${currentMonth} challenge`,
          headline: `${kpis.visits_to_goal} more visits to hit your goal.`,
          subtext: 'You are building a more consistent routine than last month.'
        },
        {
          icon: 'lucide:flame',
          badge: 'Streak milestone',
          headline: `${kpis.best_streak}-day personal best streak!`,
          subtext:
            kpis.current_streak > 0
              ? `Active streak: ${kpis.current_streak} day${kpis.current_streak === 1 ? '' : 's'} — keep the momentum alive.`
              : 'Check in today to start a fresh consecutive streak.'
        },
        {
          icon: 'lucide:award',
          badge: '13-month milestone',
          headline: `${totalLogged} total workouts logged.`,
          subtext: 'Discipline is showing up even when motivation takes a rest.'
        },
        {
          icon: 'lucide:trending-up',
          badge: 'Quarterly pace',
          headline: `${kpis.this_quarter_visits} sessions completed this quarter.`,
          subtext: 'Small daily efforts compound into lasting strength.'
        }
      ];

      // 1. Move any existing icon wrapper to the top-left ABOVE the text
      const existingIconEl = blueCard.querySelector('iconify-icon, svg');
      const iconWrapper = existingIconEl ? existingIconEl.closest('div, span') : null;
      if (iconWrapper && iconWrapper !== blueCard) {
        iconWrapper.classList.remove('ml-auto', 'self-end', 'float-right', 'right-4', 'right-5', 'right-6');
        iconWrapper.classList.add('mb-3', 'self-start');
        blueCard.insertBefore(iconWrapper, blueCard.firstChild);
      }

      // 2. Lock fixed height and stack content cleanly with bottom-right clearance
      blueCard.classList.remove('flex-row', 'items-center', 'justify-between');
      blueCard.classList.add('relative', 'h-56', 'overflow-hidden', 'flex', 'flex-col', 'justify-between', 'pb-12');

      const textNodes = Array.from(blueCard.querySelectorAll('p, span, h2, h3, div')).filter(
        (el) => el.children.length === 0 && el.textContent.trim().length > 0 && el.tagName !== 'BUTTON'
      );

      let activeIdx = 0;

      // 3. Bottom-right Next Arrow Button
      let nextBtn = document.getElementById('pf-challenge-next-btn');
      if (!nextBtn) {
        nextBtn = document.createElement('button');
        nextBtn.id = 'pf-challenge-next-btn';
        nextBtn.type = 'button';
        nextBtn.title = 'Next achievement or quote';
        nextBtn.className =
          'absolute right-4 bottom-4 flex h-9 w-9 items-center justify-center rounded-full bg-white/20 text-white transition-transform hover:bg-white/30 active:scale-95';
        nextBtn.innerHTML = '<iconify-icon icon="lucide:arrow-right" class="text-base"></iconify-icon>';
        blueCard.appendChild(nextBtn);
      }

      const renderSlide = (idx) => {
        const slide = slides[idx % slides.length];
        if (existingIconEl && existingIconEl.tagName.toLowerCase() === 'iconify-icon') {
          existingIconEl.setAttribute('icon', slide.icon);
        }
        if (textNodes.at(0)) textNodes.at(0).textContent = slide.badge;
        if (textNodes.at(1)) textNodes.at(1).textContent = slide.headline;
        if (textNodes.at(2)) textNodes.at(2).textContent = slide.subtext;
      };

      renderSlide(activeIdx);

      nextBtn.onclick = () => {
        activeIdx = (activeIdx + 1) % slides.length;
        renderSlide(activeIdx);
      };
    }


    renderPlanScreen(data) {
      const sub = data.subscription;
      if (!sub) return;

      const renewalDate = new Date(sub.expiry_date).toLocaleDateString('en-GB', {
        day: '2-digit',
        month: 'long',
        year: 'numeric'
      });
      const cycleLabel = sub.duration_type === 'annual' ? 'Annual' : 'Monthly';
      const formattedPrice = `₹${Number(sub.plan_price).toLocaleString('en-IN')}`;

      this.replaceExactText('Unlimited Plus', sub.plan_name);
      this.replaceExactText('Monthly · $59.00', `${cycleLabel} · ${formattedPrice}`);
      this.replaceExactText('02 July 2025', renewalDate);
      this.replaceLineContaining(
        'Renews 02 Jul 2025',
        `Renews ${renewalDate} · ${formattedPrice}/${cycleLabel.toLowerCase()}`
      );

      if (data.branch && data.branch.name) {
        this.replaceExactText('Downtown Club', data.branch.name);
        this.replaceExactText('Upcoming at Downtown Club', `Upcoming at ${data.branch.name}`);
      }
      if (data.member && data.member.member_code) {
        this.replaceExactText('PF-20481', data.member.member_code);
      }
    }

        renderProfileScreen(data) {
      const member = data.member;
      if (!member) return;

      if (member.joined_at) {
        const joinedStr = new Date(member.joined_at).toLocaleDateString('en-US', {
          month: 'short',
          year: 'numeric'
        });
        this.replaceLineContaining('Member since', `Member since ${joinedStr}`);
      }
      if (member.email) {
        this.replaceExactText('maya.thompson@pulsefit.club', member.email);
      }
      if (member.phone) {
        this.replaceLineContaining('+91', member.phone);
      }
      if (member.fitness_profile) {
        const { goal, height_cm, weight_kg } = member.fitness_profile;
        if (goal) this.replaceLineContaining('Strength & Conditioning', goal);
        if (height_cm) this.replaceLineContaining('168 cm', `${height_cm} cm`);
        if (weight_kg) this.replaceLineContaining('62 kg', `${weight_kg} kg`);
      }
    }

    renderProfileScreen(data) {
      const member = data.member;
      if (!member) return;

      if (member.joined_at) {
        const joinedStr = new Date(member.joined_at).toLocaleDateString('en-US', {
          month: 'short',
          year: 'numeric'
        });
        this.replaceLineContaining('Member since', `Member since ${joinedStr}`);
      }
      if (member.email) {
        this.replaceExactText('maya.thompson@pulsefit.club', member.email);
      }
    }

    // Member profile photo (migration 009): show the member's own
    // photo in the header avatar and the profile panel, or the
    // default initials icon when there is no photo (or the load
    // fails). The two <img> tags in member_dashboard.html are a
    // hardcoded demo photo (randomuser.me) — they are replaced here,
    // never left as-is. Member self-upload is out of scope for V1:
    // the owner/staff set the photo at registration or from the
    // member row.
    setMemberPhoto(data) {
      const member = data && data.member;
      if (!member) return;
      const name = member.full_name || 'Member';
      const avatars = [
        document.querySelector('header img'),
        document.querySelector('[data-member-panel="profile"] img')
      ].filter(Boolean);
      if (avatars.length === 0) return;
      if (!member.photo_path) {
        avatars.forEach((img) => {
          img.src = window.PulseFit.defaultProfileIcon(name);
          img.alt = name;
        });
        return;
      }
      avatars.forEach((img) => {
        window.PulseFit.loadMemberPhoto(img, member._id, name);
      });
    }

        bindActions() {
      const getBtn = (text) =>
        Array.from(document.querySelectorAll('button, a')).find(
          (el) => el.textContent.replace(/\s+/g, ' ').trim().toLowerCase() === text.toLowerCase()
        );

      // 1. Tab Navigation Shortcuts
      const navShortcuts = {
        'Review attendance': 'attendance',
        'Manage subscription': 'plan'
      };
      Object.entries(navShortcuts).forEach(([label, tab]) => {
        const btn = getBtn(label);
        if (btn) {
          btn.addEventListener('click', (e) => {
            e.preventDefault();
            this.selectMemberTab(tab);
          });
        }
      });

      // 2. Camera QR Scanner Overlay
      const scanBtn = getBtn('Scan attendance');
      if (scanBtn) {
        scanBtn.addEventListener('click', (e) => {
          e.preventDefault();
          this.openQrScannerModal();
        });
      }

      // 3. Profile Mutation Modal -> CQRS CMD_UPDATE_MY_PROFILE
      const editProfileBtn = getBtn('Edit personal details');
      if (editProfileBtn) {
        editProfileBtn.addEventListener('click', (e) => {
          e.preventDefault();
          this.openProfileEditModal();
        });
      }

      // 4. Billing History -> CQRS Q_MEMBER_INVOICES
      // Payment details -> Opens interactive Billing & Invoices modal
      const paymentBtn = getBtn('Payment details');
      if (paymentBtn) {
        paymentBtn.addEventListener('click', (e) => {
          e.preventDefault();
          this.openPaymentDetailsModal();
        });
      }

      // 5. Branch Directory -> CQRS Q_ALL_BRANCHES
      // View club hours -> Opens scrollable Club Hours & Locations modal
      const hoursBtn = getBtn('View club hours');
      if (hoursBtn) {
        hoursBtn.addEventListener('click', (e) => {
          e.preventDefault();
          this.openClubHoursModal();
        });
      }


      // 6. Guest Pass & CSV Export
      // View guest pass -> Opens Guest Pass Campaign RSVP Modal
      const guestBtn = getBtn('View guest pass');
      if (guestBtn) {
        guestBtn.addEventListener('click', (e) => {
          e.preventDefault();
          this.openGuestPassModal();
        });
      }

      const downloadBtn = getBtn('Download attendance');
      if (downloadBtn) {
        downloadBtn.addEventListener('click', (e) => {
          e.preventDefault();
          const logs = (this.portalData && this.portalData.attendance_logs) || [];
          if (!logs.length) return alert('No attendance logs to export.');
          const csv =
            'Date,Time,Activity,Duration (mins)\n' +
            logs
              .map((l) => {
                const d = new Date(l.checkin_at);
                return `${d.toISOString().slice(0, 10)},${d.toTimeString().slice(0, 5)},"${l.activity_type}",${l.duration_mins || 60}`;
              })
              .join('\n');
          const a = document.createElement('a');
          a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
          a.download = `Attendance_${new Date().toISOString().slice(0, 10)}.csv`;
          a.click();
        });
      }

      // View event details -> Opens scrollable Event Details modal
      const eventDetailsBtn = getBtn('View event details');
      if (eventDetailsBtn) {
        eventDetailsBtn.addEventListener('click', (e) => {
          e.preventDefault();
          this.openEventDetailsModal(0);
        });
      }

      // Save my spot -> Opens RSVP Form modal
      const saveSpotBtn = getBtn('Save my spot');
      if (saveSpotBtn) {
        saveSpotBtn.addEventListener('click', (e) => {
          e.preventDefault();
          this.openEventRsvpModal(1);
        });
      }

      // Read full notice -> Opens scrollable Maintenance Notice modal
      const noticeBtn = getBtn('Read full notice');
      if (noticeBtn) {
        noticeBtn.addEventListener('click', (e) => {
          e.preventDefault();
          this.openMaintenanceNoticeModal(0);
        });
      }

      // 7. Sign Out -> window.PulseFit.signOut() + redirect to sign-in.
      // (Was the legacy REST POST /api/auth/logout via callRest.)
      // Bind EVERY button with this text: the header button (id
      // member-header-sign-out-btn) AND the profile-panel button
      // (id member_sign_out_btn). getBtn returns only the first
      // match, which would leave the other one dead.
      Array.from(document.querySelectorAll('button, a'))
        .filter((el) => el.textContent.replace(/\s+/g, ' ').trim().toLowerCase() === 'sign out')
        .forEach((btn) => {
          btn.addEventListener('click', async () => {
            await window.PulseFit.signOut().catch(() => {});
            sessionStorage.removeItem('pulsefit_user');
            window.location.replace('./index.html');
          });
        });
    }

        openEventRsvpModal(defaultIndex = 1) {
      const existing = document.getElementById('pf-rsvp-modal');
      if (existing) existing.remove();

      const events = (this.portalData && this.portalData.events) || [];
      const member = (this.portalData && this.portalData.member) || {};

      if (events.length === 0) {
        alert('No upcoming club events are open for registration right now.');
        return;
      }

      const selectedIdx = events[defaultIndex] ? defaultIndex : 0;

      const modal = document.createElement('div');
      modal.id = 'pf-rsvp-modal';
      modal.className = 'fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs';

      modal.innerHTML = `
        <div class="w-full max-w-md rounded-2xl border border-border bg-card p-6 text-card-foreground shadow-xl">
          <div class="mb-4 flex items-center justify-between">
            <div>
              <h3 class="text-lg font-bold">Reserve Your Event Spot</h3>
              <p class="text-xs text-muted-foreground">Confirm your registration for an upcoming club session</p>
            </div>
            <button type="button" id="pf-rsvp-close" class="rounded-lg px-2 py-1 text-sm text-muted-foreground hover:bg-secondary">✕</button>
          </div>
          <form id="pf-rsvp-form" class="space-y-3">
            <div>
              <label class="mb-1 block text-xs font-medium text-muted-foreground">Select Event</label>
              <select name="event_id" required class="w-full rounded-lg border border-input bg-background px-3 py-2 text-sm">
                ${events
                  .map(
                    (ev, i) =>
                      `<option value="${ev._id}" ${i === selectedIdx ? 'selected' : ''}>${ev.title} — ${ev.schedule_text} (${Math.max(0, ev.capacity - ev.registered_count)} spots left)</option>`
                  )
                  .join('')}
              </select>
            </div>
            <div>
              <label class="mb-1 block text-xs font-medium text-muted-foreground">Member</label>
              <input type="text" readonly value="${member.full_name || ''} (${member.member_code || ''})"
                class="w-full rounded-lg border border-input bg-muted/50 px-3 py-2 text-sm text-muted-foreground" />
            </div>
            <div>
              <label class="mb-1 block text-xs font-medium text-muted-foreground">Notes / Preferences (Optional)</label>
              <input type="text" name="notes" placeholder="e.g., First time attending, need beginner modifications"
                class="w-full rounded-lg border border-input bg-background px-3 py-2 text-sm" />
            </div>
            <div class="mt-5 flex justify-end gap-2 pt-2">
              <button type="button" id="pf-rsvp-cancel"
                class="min-h-10 rounded-lg border border-input px-4 text-sm font-medium hover:bg-secondary">Cancel</button>
              <button type="submit" id="pf-rsvp-submit"
                class="min-h-10 rounded-lg bg-primary px-4 text-sm font-semibold text-primary-foreground">Confirm Spot</button>
            </div>
          </form>
        </div>
      `;

      document.body.appendChild(modal);

      const closeModal = () => modal.remove();
      modal.querySelector('#pf-rsvp-close').addEventListener('click', closeModal);
      modal.querySelector('#pf-rsvp-cancel').addEventListener('click', closeModal);
      modal.addEventListener('click', (e) => {
        if (e.target === modal) closeModal();
      });

      modal.querySelector('#pf-rsvp-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const submitBtn = modal.querySelector('#pf-rsvp-submit');
        const fd = new FormData(e.target);

        submitBtn.disabled = true;
        submitBtn.textContent = 'Reserving...';

        try {
          await this.executeCommand('CMD_REGISTER_EVENT', {
            event_id: fd.get('event_id'),
            notes: fd.get('notes')
          });
          closeModal();
          await this.loadPortalData();
        } catch (err) {
          alert(err.message);
          submitBtn.disabled = false;
          submitBtn.textContent = 'Confirm Spot';
        }
      });
    }

    openGuestPassModal() {
      const existing = document.getElementById('pf-guest-modal');
      if (existing) existing.remove();

      const member = (this.portalData && this.portalData.member) || {};
      const offers = (this.portalData && this.portalData.offers) || [];
      const activeOffer = offers.at(0);
      const todayIso = new Date().toISOString().slice(0, 10);

      const modal = document.createElement('div');
      modal.id = 'pf-guest-modal';
      modal.className = 'fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs';

      modal.innerHTML = `
        <div class="w-full max-w-md rounded-2xl border border-border bg-card p-6 text-card-foreground shadow-xl">
          <div class="mb-4 flex items-center justify-between">
            <div>
              <span class="text-xs font-semibold uppercase tracking-wider text-primary">Member Perk</span>
              <h3 class="mt-0.5 text-lg font-bold">${activeOffer ? activeOffer.title : 'Bring a Friend, Train Together'}</h3>
            </div>
            <button type="button" id="pf-guest-close" class="rounded-lg px-2 py-1 text-sm text-muted-foreground hover:bg-secondary">✕</button>
          </div>

          <form id="pf-guest-form" class="space-y-3">
            <div>
              <label class="mb-1 block text-xs font-medium text-muted-foreground">Guest Full Name</label>
              <input type="text" name="guest_name" required minlength="2" maxlength="100" placeholder="e.g., Kabir Mehta"
                class="w-full rounded-lg border border-input bg-background px-3 py-2 text-sm" />
            </div>

            <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label class="mb-1 block text-xs font-medium text-muted-foreground">Guest Phone Number</label>
                <input type="tel" name="guest_phone" required pattern="[0-9+ ]{10,15}" placeholder="9876543210"
  class="w-full rounded-lg border border-input bg-background px-3 py-2 text-sm" />
              </div>
              <div>
                <label class="mb-1 block text-xs font-medium text-muted-foreground">Planned Visit Date</label>
                <input type="date" name="visit_date" required min="${todayIso}" value="${todayIso}"
                  class="w-full rounded-lg border border-input bg-background px-3 py-2 text-sm" />
              </div>
            </div>

            <div>
              <label class="mb-1 block text-xs font-medium text-muted-foreground">Host Member</label>
              <input type="text" readonly value="${member.full_name || ''} (${member.member_code || 'MEM-100001'})"
                class="w-full rounded-lg border border-input bg-muted/50 px-3 py-2 text-sm text-muted-foreground" />
            </div>

            <!-- Issued Pass Code Card (Shown after the database insert succeeds) -->
            <div id="pf-guest-result" class="hidden rounded-xl border border-emerald-500/40 bg-emerald-500/15 p-4 text-center">
              <div class="text-xs font-medium text-emerald-700 dark:text-emerald-300">Complimentary Day Pass Issued</div>
              <div class="mt-1.5 flex items-center justify-center gap-2">
                <span id="pf-guest-code-display" class="font-mono text-lg font-bold tracking-wider text-emerald-600"></span>
                <button type="button" id="pf-guest-copy-btn"
                  class="rounded-md border border-emerald-500/40 bg-background px-2 py-1 text-[11px] font-semibold hover:bg-secondary">
                  Copy
                </button>
              </div>
              <div class="mt-1.5 text-[11px] text-muted-foreground">
                Valid for <span id="pf-guest-summary" class="font-medium text-foreground"></span>. Present at reception on arrival.
              </div>
            </div>

            <div class="mt-5 flex justify-end gap-2 pt-2">
              <button type="button" id="pf-guest-cancel"
                class="min-h-10 rounded-lg border border-input px-4 text-sm font-medium hover:bg-secondary">Close</button>
              <button type="submit" id="pf-guest-submit"
                class="min-h-10 rounded-lg bg-primary px-4 text-sm font-semibold text-primary-foreground">Generate Guest Pass</button>
            </div>
          </form>
        </div>
      `;

      document.body.appendChild(modal);

      const closeModal = () => modal.remove();
      modal.querySelector('#pf-guest-close').addEventListener('click', closeModal);
      modal.querySelector('#pf-guest-cancel').addEventListener('click', closeModal);
      modal.addEventListener('click', (e) => {
        if (e.target === modal) closeModal();
      });

      const copyBtn = modal.querySelector('#pf-guest-copy-btn');
      copyBtn.addEventListener('click', async () => {
        const codeText = modal.querySelector('#pf-guest-code-display').textContent;
        if (!codeText) return;
        await navigator.clipboard.writeText(codeText).catch(() => {});
        copyBtn.textContent = 'Copied ✓';
        setTimeout(() => (copyBtn.textContent = 'Copy'), 2000);
      });

      modal.querySelector('#pf-guest-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const submitBtn = modal.querySelector('#pf-guest-submit');
        const resultBox = modal.querySelector('#pf-guest-result');
        const codeDisplay = modal.querySelector('#pf-guest-code-display');
        const summaryEl = modal.querySelector('#pf-guest-summary');
        const fd = new FormData(e.target);

        submitBtn.disabled = true;
        submitBtn.textContent = 'Issuing Pass...';

        try {
          const res = await this.executeCommand('CMD_CLAIM_GUEST_PASS', {
            offer_id: activeOffer ? activeOffer._id : null,
            guest_name: fd.get('guest_name'),
            guest_phone: fd.get('guest_phone'),
            visit_date: fd.get('visit_date')
          });

          codeDisplay.textContent = res.pass_code;
          summaryEl.textContent = `${res.guest_name} on ${res.visit_date}`;
          resultBox.classList.remove('hidden');
          submitBtn.classList.add('hidden');

          // Lock form inputs after pass is generated
          modal.querySelectorAll('input').forEach((inp) => (inp.readOnly = true));
          await this.loadPortalData();
        } catch (err) {
          alert(err.message);
          submitBtn.disabled = false;
          submitBtn.textContent = 'Generate Guest Pass';
        }
      });
    }

        openEventDetailsModal(eventIndex = 0) {
      const existing = document.getElementById('pf-details-modal');
      if (existing) existing.remove();

      const events = (this.portalData && this.portalData.events) || [];
      const ev = events[eventIndex] || events.at(0);

      if (!ev) {
        alert('No event details available right now.');
        return;
      }

      const eventDate = ev.event_date
        ? new Date(ev.event_date).toLocaleDateString('en-US', {
            weekday: 'long',
            day: 'numeric',
            month: 'long',
            year: 'numeric'
          })
        : ev.schedule_text;

      const spotsLeft = Math.max(0, (ev.capacity || 20) - (ev.registered_count || 0));

      const modal = document.createElement('div');
      modal.id = 'pf-details-modal';
      modal.className = 'fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs';

      modal.innerHTML = `
        <div class="flex max-h-[82vh] w-full max-w-md flex-col rounded-2xl border border-border bg-card text-card-foreground shadow-xl">
          <!-- Fixed Header -->
          <div class="flex items-start justify-between border-b border-border px-6 py-4">
            <div>
              <span class="text-xs font-semibold uppercase tracking-wider text-primary">${ev.schedule_text || 'Upcoming Event'}</span>
              <h3 class="mt-0.5 text-lg font-bold leading-snug">${ev.title}</h3>
            </div>
            <button type="button" id="pf-ev-close" class="rounded-lg px-2 py-1 text-sm text-muted-foreground hover:bg-secondary">✕</button>
          </div>

          <!-- Scrollable Content Body -->
          <div class="space-y-4 overflow-y-auto px-6 py-4 text-sm">
            <div class="grid grid-cols-2 gap-3 rounded-xl border border-border bg-muted/40 p-3 text-xs">
              <div>
                <span class="block text-muted-foreground">Date</span>
                <span class="font-semibold">${eventDate}</span>
              </div>
              <div>
                <span class="block text-muted-foreground">Location / Zone</span>
                <span class="font-semibold">${ev.zone || 'Main Studio'}</span>
              </div>
              <div>
                <span class="block text-muted-foreground">Capacity</span>
                <span class="font-semibold">${ev.registered_count || 0} / ${ev.capacity || 20} registered</span>
              </div>
              <div>
                <span class="block text-muted-foreground">Availability</span>
                <span class="font-semibold text-emerald-600">${spotsLeft} spots left</span>
              </div>
            </div>

            <div>
              <h4 class="mb-1 text-xs font-semibold uppercase tracking-wide text-muted-foreground">Session Overview & Guidelines</h4>
              <p class="leading-relaxed text-foreground/90 whitespace-pre-line">${
                ev.description ||
                `Join our certified coaching team in ${ev.zone || 'Main Studio'} for ${ev.title}. Please arrive 10 minutes early for warm-up and equipment setup, bring a water bottle, and wear clean indoor training shoes.`
              }</p>
            </div>
          </div>

          <!-- Fixed Footer -->
          <div class="flex items-center justify-end gap-2 border-t border-border px-6 py-3">
            <button type="button" id="pf-ev-ok"
              class="min-h-10 rounded-lg border border-input px-4 text-sm font-medium hover:bg-secondary">Close</button>
            <button type="button" id="pf-ev-rsvp"
              class="min-h-10 rounded-lg bg-primary px-4 text-sm font-semibold text-primary-foreground">Save My Spot</button>
          </div>
        </div>
      `;

      document.body.appendChild(modal);

      const closeModal = () => modal.remove();
      modal.querySelector('#pf-ev-close').addEventListener('click', closeModal);
      modal.querySelector('#pf-ev-ok').addEventListener('click', closeModal);
      modal.addEventListener('click', (e) => {
        if (e.target === modal) closeModal();
      });

      modal.querySelector('#pf-ev-rsvp').addEventListener('click', () => {
        closeModal();
        this.openEventRsvpModal(eventIndex);
      });
    }

    openMaintenanceNoticeModal(noticeIndex = 0) {
      const existing = document.getElementById('pf-notice-modal');
      if (existing) existing.remove();

      const notices = (this.portalData && this.portalData.notices) || [];
      const notice = notices[noticeIndex] || notices.at(0);

      const title = notice ? notice.title : 'Club Operations & Facility Status';
      const zone = notice ? notice.affected_zone : 'All Club Zones';
      const windowText = notice ? notice.schedule_window : 'Normal Operating Hours';
      const publishedDate = notice && notice.published_at
        ? new Date(notice.published_at).toLocaleDateString('en-US', {
            weekday: 'short',
            day: 'numeric',
            month: 'short',
            year: 'numeric'
          })
        : 'Today';
      const bodyText = notice
        ? (notice.details ||
           `${notice.title} is scheduled during ${notice.schedule_window} affecting ${notice.affected_zone}. All other workout floors, locker rooms, and group studios remain open as usual. Thank you for your patience while we keep the facility in top shape.`)
        : 'All club zones, recovery suites, and training equipment are operating normally with no scheduled downtime.';

      const modal = document.createElement('div');
      modal.id = 'pf-notice-modal';
      modal.className = 'fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs';

      modal.innerHTML = `
        <div class="flex max-h-[82vh] w-full max-w-md flex-col rounded-2xl border border-border bg-card text-card-foreground shadow-xl">
          <!-- Fixed Header -->
          <div class="flex items-start justify-between border-b border-border px-6 py-4">
            <div>
              <span class="inline-block rounded-md bg-amber-500/15 px-2 py-0.5 text-[11px] font-semibold text-amber-600">Club Update · ${publishedDate}</span>
              <h3 class="mt-1 text-lg font-bold leading-snug">${title}</h3>
            </div>
            <button type="button" id="pf-notice-close" class="rounded-lg px-2 py-1 text-sm text-muted-foreground hover:bg-secondary">✕</button>
          </div>

          <!-- Scrollable Content Body -->
          <div class="space-y-4 overflow-y-auto px-6 py-4 text-sm">
            <div class="grid grid-cols-2 gap-3 rounded-xl border border-border bg-muted/40 p-3 text-xs">
              <div>
                <span class="block text-muted-foreground">Affected Zone</span>
                <span class="font-semibold">${zone}</span>
              </div>
              <div>
                <span class="block text-muted-foreground">Schedule Window</span>
                <span class="font-semibold">${windowText}</span>
              </div>
            </div>

            <div>
              <h4 class="mb-1 text-xs font-semibold uppercase tracking-wide text-muted-foreground">Full Notice Details</h4>
              <p class="leading-relaxed text-foreground/90 whitespace-pre-line">${bodyText}</p>
            </div>
          </div>

          <!-- Fixed Footer -->
          <div class="flex justify-end border-t border-border px-6 py-3">
            <button type="button" id="pf-notice-ok"
              class="min-h-10 rounded-lg bg-primary px-5 text-sm font-semibold text-primary-foreground">OK</button>
          </div>
        </div>
      `;

      document.body.appendChild(modal);

      const closeModal = () => modal.remove();
      modal.querySelector('#pf-notice-close').addEventListener('click', closeModal);
      modal.querySelector('#pf-notice-ok').addEventListener('click', closeModal);
      modal.addEventListener('click', (e) => {
        if (e.target === modal) closeModal();
      });
    }

        async openClubHoursModal() {
      const existing = document.getElementById('pf-hours-modal');
      if (existing) existing.remove();

      let branches = [];
      try {
        branches = await this.executeQuery('Q_ALL_BRANCHES');
      } catch (_) {
        if (this.portalData && this.portalData.branch) {
          branches = [this.portalData.branch];
        }
      }

      const homeBranch = (this.portalData && this.portalData.branch) || branches.at(0) || {
        name: 'Gomti Nagar Flagship',
        branch_code: 'LKO-01',
        status: 'open',
        location: { address: '12 Vibhuti Khand', city: 'Lucknow', postal_code: '226010' },
        zones: ['Cardio', 'Free Weights', 'CrossFit']
      };

      const modal = document.createElement('div');
      modal.id = 'pf-hours-modal';
      modal.className = 'fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs';

      modal.innerHTML = `
        <div class="flex max-h-[82vh] w-full max-w-md flex-col rounded-2xl border border-border bg-card text-card-foreground shadow-xl">
          <!-- Fixed Header -->
          <div class="flex items-start justify-between border-b border-border px-6 py-4">
            <div>
              <span class="inline-block rounded-md bg-emerald-500/15 px-2 py-0.5 text-[11px] font-semibold uppercase text-emerald-600">
                ${homeBranch.status === 'open' ? 'Open Now' : (homeBranch.status || 'Open')} · ${homeBranch.branch_code || 'Club'}
              </span>
              <h3 class="mt-1 text-lg font-bold leading-snug">${homeBranch.name}</h3>
            </div>
            <button type="button" id="pf-hours-close" class="rounded-lg px-2 py-1 text-sm text-muted-foreground hover:bg-secondary">✕</button>
          </div>

          <!-- Scrollable Content Body -->
          <div class="space-y-4 overflow-y-auto px-6 py-4 text-sm">
            <div class="rounded-xl border border-border bg-muted/40 p-3.5 text-xs space-y-2">
              <div class="flex justify-between">
                <span class="text-muted-foreground">Monday – Friday</span>
                <span class="font-semibold">5:30 AM – 10:30 PM</span>
              </div>
              <div class="flex justify-between border-t border-border/60 pt-2">
                <span class="text-muted-foreground">Saturday</span>
                <span class="font-semibold">6:00 AM – 10:00 PM</span>
              </div>
              <div class="flex justify-between border-t border-border/60 pt-2">
                <span class="text-muted-foreground">Sunday & Holidays</span>
                <span class="font-semibold">7:00 AM – 8:00 PM</span>
              </div>
            </div>

            <div>
              <h4 class="mb-1 text-xs font-semibold uppercase tracking-wide text-muted-foreground">Address & Available Zones</h4>
              <p class="text-foreground/90">
                ${homeBranch.location ? `${homeBranch.location.address}, ${homeBranch.location.city} ${homeBranch.location.postal_code || ''}` : 'Main Club Campus'}
              </p>
              <div class="mt-2 flex flex-wrap gap-1.5">
                ${(Array.isArray(homeBranch.zones) ? homeBranch.zones : ['Cardio', 'Free Weights', 'CrossFit'])
                  .map((z) => `<span class="rounded-md bg-secondary px-2.5 py-1 text-xs font-medium text-secondary-foreground">${z}</span>`)
                  .join('')}
              </div>
            </div>

            ${
              branches.length > 1
                ? `<div>
                    <h4 class="mb-1.5 text-xs font-semibold uppercase tracking-wide text-muted-foreground">All Accessible Branches (${branches.length})</h4>
                    <div class="space-y-2">
                      ${branches
                        .map(
                          (b) => `
                          <div class="rounded-lg border border-border p-2.5 text-xs">
                            <div class="font-semibold">${b.name} (${b.branch_code})</div>
                            <div class="text-muted-foreground">${b.location?.address || ''}, ${b.location?.city || ''}</div>
                          </div>`
                        )
                        .join('')}
                    </div>
                  </div>`
                : ''
            }
          </div>

          <!-- Fixed Footer -->
          <div class="flex justify-end border-t border-border px-6 py-3">
            <button type="button" id="pf-hours-ok"
              class="min-h-10 rounded-lg bg-primary px-5 text-sm font-semibold text-primary-foreground">OK</button>
          </div>
        </div>
      `;

      document.body.appendChild(modal);

      const closeModal = () => modal.remove();
      modal.querySelector('#pf-hours-close').addEventListener('click', closeModal);
      modal.querySelector('#pf-hours-ok').addEventListener('click', closeModal);
      modal.addEventListener('click', (e) => {
        if (e.target === modal) closeModal();
      });
    }

        async openPaymentDetailsModal() {
      const existing = document.getElementById('pf-payment-modal');
      if (existing) existing.remove();

      let invoices = [];
      try {
        invoices = await this.executeQuery('Q_MEMBER_INVOICES');
      } catch (err) {
        invoices = (this.portalData && this.portalData.invoices) || [];
      }

      const modal = document.createElement('div');
      modal.id = 'pf-payment-modal';
      modal.className = 'fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs';

      const formatCurrency = (val) => `₹${Number(val || 0).toLocaleString('en-IN', { minimumFractionDigits: 2 })}`;
      const formatDate = (dt) =>
        dt
          ? new Date(dt).toLocaleDateString('en-IN', { day: '2-digit', month: 'short', year: 'numeric' })
          : '—';

      const invoiceListHtml =
        invoices.length === 0
          ? `<div class="rounded-xl border border-border bg-muted/40 p-6 text-center text-sm text-muted-foreground">
               No invoices or billing records found yet.
             </div>`
          : invoices
              .map((inv, idx) => {
                const isPaid = (inv.status || '').toLowerCase() === 'paid';
                const badgeClass = isPaid
                  ? 'bg-emerald-500/15 text-emerald-600'
                  : 'bg-amber-500/15 text-amber-600';

                const itemsHtml = Array.isArray(inv.line_items)
                  ? inv.line_items
                      .map(
                        (item) => `
                        <div class="flex justify-between text-xs py-1">
                          <span class="text-foreground/90">${item.description || 'Membership Fee'} × ${item.quantity || 1}</span>
                          <span class="font-medium">${formatCurrency(item.amount)}</span>
                        </div>`
                      )
                      .join('')
                  : '';

                return `
                  <div class="rounded-xl border border-border bg-background transition-colors">
                    <button type="button" data-inv-toggle="${idx}"
                      class="flex w-full items-center justify-between gap-3 p-3.5 text-left hover:bg-muted/40 rounded-xl">
                      <div>
                        <div class="flex items-center gap-2">
                          <span class="text-sm font-bold">${inv.invoice_number || `INV-${idx + 1}`}</span>
                          <span class="rounded-md px-2 py-0.5 text-[10px] font-semibold uppercase ${badgeClass}">
                            ${inv.status || 'paid'}
                          </span>
                        </div>
                        <div class="mt-0.5 text-xs text-muted-foreground">
                          ${formatDate(inv.paid_at || inv.issued_at)} · ${inv.payment_mode || 'UPI'}
                        </div>
                      </div>
                      <div class="flex items-center gap-2">
                        <span class="text-sm font-bold">${formatCurrency(inv.total_amount)}</span>
                        <iconify-icon icon="lucide:chevron-down" class="text-muted-foreground"></iconify-icon>
                      </div>
                    </button>

                    <!-- Expandable Invoice Breakdown -->
                    <div id="pf-inv-detail-${idx}" class="hidden border-t border-border bg-muted/30 px-3.5 py-3 text-xs space-y-2 rounded-b-xl">
                      ${itemsHtml ? `<div class="border-b border-border/60 pb-2">${itemsHtml}</div>` : ''}
                      <div class="flex justify-between text-muted-foreground">
                        <span>Subtotal</span>
                        <span>${formatCurrency(inv.subtotal)}</span>
                      </div>
                      <div class="flex justify-between text-muted-foreground">
                        <span>GST (18%)</span>
                        <span>${formatCurrency(inv.tax_amount)}</span>
                      </div>
                      <div class="flex justify-between border-t border-border/60 pt-1.5 font-bold text-foreground">
                        <span>Total Paid</span>
                        <span>${formatCurrency(inv.total_amount)}</span>
                      </div>
                    </div>
                  </div>
                `;
              })
              .join('');

      modal.innerHTML = `
        <div class="flex max-h-[82vh] w-full max-w-md flex-col rounded-2xl border border-border bg-card text-card-foreground shadow-xl">
          <!-- Fixed Header -->
          <div class="flex items-start justify-between border-b border-border px-6 py-4">
            <div>
              <span class="text-xs font-semibold uppercase tracking-wider text-primary">Billing History</span>
              <h3 class="mt-0.5 text-lg font-bold leading-snug">Invoices & Payments (${invoices.length})</h3>
            </div>
            <button type="button" id="pf-pay-close" class="rounded-lg px-2 py-1 text-sm text-muted-foreground hover:bg-secondary">✕</button>
          </div>

          <!-- Scrollable Interactive Invoice List -->
          <div class="space-y-2.5 overflow-y-auto px-6 py-4">
            <p class="text-xs text-muted-foreground">Tap any invoice below to inspect tax and line-item details.</p>
            ${invoiceListHtml}
          </div>

          <!-- Fixed Footer -->
          <div class="flex justify-end border-t border-border px-6 py-3">
            <button type="button" id="pf-pay-ok"
              class="min-h-10 rounded-lg bg-primary px-5 text-sm font-semibold text-primary-foreground">OK</button>
          </div>
        </div>
      `;

      document.body.appendChild(modal);

      // Toggle individual invoice breakdown on click
      modal.querySelectorAll('[data-inv-toggle]').forEach((btn) => {
        btn.addEventListener('click', () => {
          const idx = btn.getAttribute('data-inv-toggle');
          const detailBox = modal.querySelector(`#pf-inv-detail-${idx}`);
          if (detailBox) detailBox.classList.toggle('hidden');
        });
      });

      const closeModal = () => modal.remove();
      modal.querySelector('#pf-pay-close').addEventListener('click', closeModal);
      modal.querySelector('#pf-pay-ok').addEventListener('click', closeModal);
      modal.addEventListener('click', (e) => {
        if (e.target === modal) closeModal();
      });
    }


    async openQrScannerModal() {
      const overlay = document.getElementById('pf-qr-overlay');
      if (!overlay) return;

      const video = document.getElementById('pf-qr-video');
      const statusEl = document.getElementById('pf-qr-status');
      const banner = document.getElementById('pf-qr-banner');
      const closeBtn = document.getElementById('pf-qr-close');
      const okBtn = document.getElementById('pf-qr-ok-btn');

      let stream = null;
      let scanning = true;

      banner.classList.add('hidden');
      banner.classList.remove('flex');
      statusEl.classList.remove('hidden');
      statusEl.textContent = 'Starting camera...';

      overlay.classList.remove('hidden');
      overlay.classList.add('flex');

      const closeOverlay = () => {
        scanning = false;
        if (stream) stream.getTracks().forEach((track) => track.stop());
        video.srcObject = null;
        overlay.classList.add('hidden');
        overlay.classList.remove('flex');
      };

      closeBtn.onclick = closeOverlay;
      okBtn.onclick = closeOverlay;

      const handleDecodedQr = async (rawText) => {
        scanning = false;
        statusEl.textContent = 'Verifying QR security key...';

        try {
          const qrObj = JSON.parse(rawText);
          if (!qrObj || !qrObj.qr_token) {
            throw new Error('QR code missing cryptic key (qr_token).');
          }

          // H12: {qr_token} ONLY, authenticated — the server
          // resolves the member from the session JWT.
          const checkin = await this.callRest('/attendance/member-checkin', {
            method: 'POST',
            body: JSON.stringify({ qr_token: qrObj.qr_token })
          });

          if (stream) stream.getTracks().forEach((track) => track.stop());
          statusEl.classList.add('hidden');
          const bannerText = document.getElementById('pf-qr-banner-text');
          if (bannerText) {
            bannerText.textContent = checkin && checkin.already_checked_in
              ? 'Already checked in today'
              : 'Attendance marked';
          }
          banner.classList.remove('hidden');
          banner.classList.add('flex');

          await this.loadPortalData();
        } catch (err) {
          statusEl.textContent = `Verification failed: ${err.message}`;
          setTimeout(() => {
            if (!overlay.classList.contains('hidden')) {
              scanning = true;
              statusEl.textContent = 'Align the entrance QR inside the frame';
              requestAnimationFrame(scanLoop);
            }
          }, 2000);
        }
      };

      const canvas = document.createElement('canvas');
      const ctx = canvas.getContext('2d', { willReadFrequently: true });
      const nativeDetector =
        'BarcodeDetector' in window
          ? new window.BarcodeDetector({ formats: ['qr_code'] })
          : null;

      const scanLoop = async () => {
        if (!scanning) return;

        if (video.readyState === video.HAVE_ENOUGH_DATA) {
          if (nativeDetector) {
            try {
              const barcodes = await nativeDetector.detect(video);
              if (barcodes.length > 0 && barcodes.at(0).rawValue) {
                await handleDecodedQr(barcodes.at(0).rawValue);
                return;
              }
            } catch (_) {}
          }

          if (typeof window.jsQR === 'function') {
            canvas.width = video.videoWidth;
            canvas.height = video.videoHeight;
            ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
            const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
            const code = window.jsQR(imgData.data, imgData.width, imgData.height, {
              inversionAttempts: 'dontInvert'
            });
            if (code && code.data) {
              await handleDecodedQr(code.data);
              return;
            }
          }
        }

        requestAnimationFrame(scanLoop);
      };

      try {
        stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: 'environment' },
          audio: false
        });
        video.srcObject = stream;
        statusEl.textContent = 'Point camera at the gym QR code';
        requestAnimationFrame(scanLoop);
      } catch (err) {
        statusEl.textContent = 'Camera access denied or unavailable on this device.';
      }
    }



    replaceTextContaining(phrase, newText) {
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, null, false);
      let node;
      while ((node = walker.nextNode())) {
        if (node.nodeValue.toLowerCase().includes(phrase.toLowerCase())) {
          node.nodeValue = newText;
        }
      }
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

    replaceLineContaining(phrase, newLine) {
      const elements = Array.from(document.querySelectorAll('p, div, span, h1, h2, h3, label'));
      const match = elements.find(
        (el) =>
          el.textContent.toLowerCase().includes(phrase.toLowerCase()) &&
          el.children.length <= 2 &&
          el.textContent.trim().length < 110
      );
      if (match) match.textContent = newLine;
    }
  }

  // Safe bootstrap for both classic <script> and Vite <script type="module">
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => new PulseFitMemberPortal());
  } else {
    new PulseFitMemberPortal();
  }
})();


