#!/usr/bin/env bash
# ============================================================================
# deploy-pulsefit.sh — auto-deploy PulseFit to Supabase, driven by a .env file
#
# Everything here runs through `npx supabase` — no separate API token needed.
# The only values in .env are things you already have: the project ref,
# the anon + service_role keys, the database password, and (optionally)
# the Vercel URL.
#
# What it runs (Phases 1-8 of the deploy guide):
#   Phase 1  - checks the project is reachable (the project must already
#              exist in the dashboard; this script does not create it)
#   Phase 2  - runs the migrations with `npx supabase db push --remote`,
#              in the RIGHT order (001, 005, 009, 002, 006, 003, 007, 008)
#   Phase 2b - enables pg_cron + pg_net (a small 000_extensions.sql
#              migration the script creates — see below)
#   Phase 3  - pulls the 11 Edge Functions from GitHub if they are missing,
#              then runs `npx supabase functions deploy`
#   Phase 4  - sets all Edge Function secrets with `npx supabase secrets set`
#   Phase 5  - runs 004_cron.sql (the nightly cron job) with db push
#   Phase 6  - builds frontend/supabase-config.js from .env, commits and
#              pushes it (this triggers the Vercel redeploy), sets
#              FRONTEND_URL if you filled it in
#   Phase 7  - runs the seed (twice, to prove it is idempotent)
#   Phase 8  - automated smoke checks (functions list, owner sign-in,
#              direct-grant 401 check) + prints the manual checklist
#
# How the migrations get the right order (db push alone can't do it):
#   `db push` applies every migration file in the folder, in filename
#   order — but this project needs 001, 005, 002, 006, 003, 007, 008 (003
#   needs the sequence created in 005; 008 grants service_role on tables
#   that only exist after 001-007) and 004 last. 009 (member profile
#   photos) adds members.photo_path, which 003 now selects — so 009
#   must land BEFORE 003 runs. It is deliberately NOT held back in
#   stage A, so it applies with 001/005, ahead of 003 in stage C.
#   So the script runs
#   db push in stages, temporarily moving the not-yet-wanted files out
#   of supabase/migrations/ and moving them back after each push. The
#   files themselves are never renamed, so the migration history table
#   records the true versions (001-007) and a later db push correctly
#   sees them as applied. Every push uses --include-all, because later
#   stages apply files with SMALLER version numbers than ones already
#   applied (e.g. 002 after 005), which db push skips by default.
#   If the script fails mid-stage, a cleanup trap moves every file back
#   and restores 004, so the folder is never left in a staged state.
#   (Re-running a stage is safe: these migration files are written to
#   be re-runnable — IF NOT EXISTS / DROP ... IF EXISTS / CREATE OR
#   REPLACE — so if you already ran one in the SQL editor, the push
#   just applies it again harmlessly.)
#
# Extensions: pg_cron + pg_net are enabled by a real migration file the
#   script creates once — supabase/migrations/000_extensions.sql
#   (CREATE EXTENSION IF NOT EXISTS ...). It is committed with the rest
#   in Phase 6, so the repo and the database stay in step.
#
# One-step run (this script lives in the repo itself):
#   git clone https://github.com/Abhaykumar-dev01/gym_native.git
#   cd gym_native
#   bash deploy-pulsefit.sh
# If .env is missing, the script creates it from .env.example and opens it
# in nano so you fill in the values, then proceeds to the phases. If .env
# already exists, it is used as-is.
#
# Non-interactive mode (for CI, e.g. GitHub Actions):
#   bash deploy-pulsefit.sh --yes
# Skips the confirmation prompt and never asks for .env values — everything
# must already be set (in .env or the environment). Long-lived secrets
# (ENCRYPTION_KEY, SEED_TOKEN, NIGHTLY_JOB_SECRET, the SEED_*_PASSWORDs)
# are never generated in this mode: a CI runner's .env is thrown away
# after the run, and regenerating them would stop matching the live
# project (the encryption key would no longer decrypt existing data, the
# cron job would call with the wrong secret, the seed passwords would
# stop matching the accounts). Set them once — run locally first (the
# script generates them and saves them to .env), then copy them from
# .env into the CI secrets.
#
# Behaviour:
#   - Stops at the first error (set -e). Fix the error, run it again —
#     finished steps are recorded in .deploy-state/ and skipped on re-run.
#   - Values the script generates (ENCRYPTION_KEY, SEED_TOKEN,
#     NIGHTLY_JOB_SECRET, and any blank seed passwords) are written back
#     into .env, so a re-run reuses them instead of generating new ones.
#   - --clean clears .deploy-state/ and the CLI link marker and runs a fresh
#     deploy (for residues from failed attempts). .env is never touched.
#   - 003_rpc.sql is re-applied automatically when it changes (tracked by
#     a hash in .deploy-state/): `db push` never re-runs an applied
#     migration, so without this an edited 003 would never reach the DB.
#   - .env is added to .gitignore automatically. Never commit it.
# ============================================================================
set -euo pipefail

# --- args -------------------------------------------------------------------
# --yes: non-interactive mode (for CI, e.g. GitHub Actions). Skips the
# confirmation prompt and never asks for .env values — everything must
# already be set (in .env or the environment). See the header.
NONINTERACTIVE=false
CLEAN=false
for arg in "$@"; do
  case "$arg" in
    --yes|-y) NONINTERACTIVE=true ;;
    --clean) CLEAN=true ;;
    --help|-h)
      echo "Usage: bash deploy-pulsefit.sh [--yes] [--clean]"
      echo "  --yes   non-interactive mode (CI): no prompts, no questions;"
      echo "          all values must already be set in .env or the environment."
      echo "  --clean clear local deploy residues (.deploy-state/, the CLI link"
      echo "          marker) and run a fresh deploy. .env (keys and generated"
      echo "          secrets) is never touched."
      exit 0 ;;
    *) echo "ERROR: unknown argument: $arg (only --yes and --clean are supported)"; exit 1 ;;
  esac
done

# --clean: clear local residues from failed attempts, then run a fresh deploy.
# Only local deploy state is removed. .env (keys + generated secrets) is never
# touched, and the remote project is never touched (migrations and functions
# re-apply idempotently by the deploy itself).
if [ "$CLEAN" = true ]; then
  echo "Cleaning local residues from failed attempts..."
  if [ -d .deploy-state ]; then
    rm -rf .deploy-state
    echo "  removed .deploy-state/ (step markers — every step will run again)"
  fi
  if [ -f supabase/.temp/project-ref ]; then
    rm -f supabase/.temp/project-ref
    echo "  removed supabase/.temp/project-ref (CLI link marker — will re-link)"
  fi
  echo "  kept .env (keys and generated secrets are preserved)"
fi

REPO="Abhaykumar-dev01/gym_native"
BRANCH="main"
TMPDIR="$(mktemp -d)"
HOLD="$TMPDIR/hold"
mkdir -p "$HOLD"

# Restore any migration files moved out of the way, and restore 004 if its
# placeholders were temporarily filled in. Runs on every exit (success or
# failure), so a failed push never leaves the folder in a staged state.
cleanup() {
  if [ -d "$HOLD" ]; then
    mv "$HOLD"/*.sql supabase/migrations/ 2>/dev/null || true
  fi
  if [ -f "$TMPDIR/004_backup.sql" ]; then
    cp "$TMPDIR/004_backup.sql" supabase/migrations/004_cron.sql 2>/dev/null || true
  fi
  rm -rf "$TMPDIR"
}
trap cleanup EXIT

# --- helpers ---------------------------------------------------------------
step_done() { [ -f ".deploy-state/$1.done" ]; }
mark_done() { mkdir -p .deploy-state; touch ".deploy-state/$1.done"; }

# Generate a 12-char password: 3 upper + 3 lower + 3 digits + 3 symbols.
gen_password() {
  local up low dig sym all
  up=$(tr -dc 'A-Z' < /dev/urandom | head -c 3)
  low=$(tr -dc 'a-z' < /dev/urandom | head -c 3)
  dig=$(tr -dc '0-9' < /dev/urandom | head -c 3)
  sym=$(tr -dc '!@#$%^&*' < /dev/urandom | head -c 3)
  all="${up}${low}${dig}${sym}"
  echo "$all" | fold -w1 | shuf | tr -d '\n'
  echo
}

# If $1 is empty in .env, generate a value with $2, write it back to .env.
# In --yes mode this never generates: a CI runner's .env is thrown away
# after the run, so a regenerated value would stop matching the live
# project. Set it once (run locally first, then copy it from .env into
# the CI secrets).
ensure_generated() {
  local var="$1" generator="$2" value
  value="${!var:-}"
  if [ -z "$value" ]; then
    if [ "$NONINTERACTIVE" = true ]; then
      echo "ERROR: $var is not set, and --yes mode never generates long-lived secrets."
      echo "Set it once: run this script locally (it generates the value and saves it"
      echo "to .env), then copy it into the CI secrets and run again."
      exit 1
    fi
    value="$($generator)"
    printf "%s='%s'\n" "$var" "$value" >> .env
    export "$var=$value"
    echo "  generated $var and saved it to .env"
  fi
}

# Push whatever migration files are currently in supabase/migrations/.
# --remote = the linked project; --include-all = also apply files with a
# smaller version than ones already applied (needed from stage B on);
# --skip-vault = don't touch Vault secrets from config.toml.
db_push() {
  local label="$1"
  echo "  pushing: $label"
  local rc=0
  npx --yes supabase db push --remote --include-all --skip-vault --password "$SUPABASE_DB_PASSWORD" || rc=$?
  if [ "$rc" -eq 0 ]; then
    echo "  OK: $label"
  fi
  return "$rc"
}

# Push one migration stage. If the push fails because the remote already has
# the later migrations (a re-run after a successful Phase 2, e.g. after
# --clean), restore all files and run a full push instead -- it applies
# only what is still pending (e.g. 008) -- and mark every stage done.
# 004_cron.sql is held back for that full push (it carries
# <PROJECT_REF>/<NIGHTLY_JOB_SECRET> placeholders and is only filled in
# and applied by Phase 5) — unless the remote already has 004 applied
# (a re-run after Phase 5 ran), in which case the push fails naming 004
# and 004 is restored and the push retried.
db_push_stage() {
  local label="$1"
  local out rc=0
  out=$(db_push "$label" 2>&1) || rc=$?
  if [ "$rc" -eq 0 ]; then
    echo "$out"
    return 0
  fi
  if echo "$out" | grep -q "Remote migration versions not found in local migrations directory"; then
    echo "  NOTE: the remote already has the later migrations (re-run after a successful Phase 2)."
    echo "  Restoring all files and re-checking with a full push."
    restore_all
    # 004_cron.sql carries <PROJECT_REF>/<NIGHTLY_JOB_SECRET> placeholders
    # and belongs to Phase 5, so hold it back for the full push — UNLESS
    # the remote already has 004 applied (a re-run after Phase 5 ran),
    # in which case holding it back triggers the same error for 004.
    # So: try with 004 held back; if the push fails naming 004, restore
    # 004 (it is already applied, so the push skips it) and retry.
    hold_back 004_cron.sql
    local full_out full_rc=0
    full_out=$(db_push "all migrations (already applied, nothing to do)" 2>&1) || full_rc=$?
    if [ "$full_rc" -ne 0 ] && echo "$full_out" | grep -q "Remote migration versions not found in local migrations directory" && echo "$full_out" | grep -qw "004"; then
      echo "  NOTE: the remote already has 004 applied too — restoring it and retrying."
      restore_all
      db_push "all migrations (already applied, nothing to do)"
    elif [ "$full_rc" -eq 0 ]; then
      echo "$full_out"
    else
      echo "$full_out"
      return "$full_rc"
    fi
    restore_all
    mark_done "migration-stage-a"
    mark_done "migration-stage-b"
    mark_done "migration-stage-c"
    return 0
  fi
  echo "$out"
  return "$rc"
}

# Move files out of the migrations folder into the hold dir.
hold_back() {
  local f
  for f in "$@"; do
    if [ ! -f "supabase/migrations/$f" ]; then
      echo "ERROR: migration file missing: supabase/migrations/$f"
      exit 1
    fi
    mv "supabase/migrations/$f" "$HOLD"/
  done
}
# Move everything back from the hold dir.
restore_all() { mv "$HOLD"/*.sql supabase/migrations/ 2>/dev/null || true; }

# --- 0. find the repo root and load .env ------------------------------------
if git rev-parse --show-toplevel >/dev/null 2>&1; then
  cd "$(git rev-parse --show-toplevel)"
fi
echo "Working in: $(pwd)"

# No .env yet? In interactive mode, create it from .env.example and open it
# in nano so the user fills in every value, then proceed to the phases.
# In --yes mode, use the environment (CI secrets) instead.
if [ ! -f .env ]; then
  if [ "$NONINTERACTIVE" = true ]; then
    echo "No .env file — using values from the environment (CI secrets)."
  else
    if [ -f .env.example ]; then
      cp .env.example .env
    else
      printf '%s\n' \
        "SUPABASE_PROJECT_REF=smfdemimjawohgasedrh" \
        "SUPABASE_URL=https://smfdemimjawohgasedrh.supabase.co" \
        "SUPABASE_ANON_KEY=" \
        "SUPABASE_SERVICE_ROLE_KEY=" \
        "SUPABASE_DB_PASSWORD=" \
        "FRONTEND_URL=" > .env
    fi
    echo "No .env file — created one from .env.example."
    echo "Opening it in nano. Fill in SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY"
    echo "and SUPABASE_DB_PASSWORD (the rest can stay blank), then save with"
    echo "Ctrl+O, Enter, and exit with Ctrl+X. The deploy starts right after."
    if command -v nano >/dev/null 2>&1; then
      nano .env
    else
      echo "ERROR: nano is not installed, so I cannot open .env for you."
      echo "Fill in .env by hand (see .env.example for where each value comes from),"
      echo "then run the script again."
      exit 1
    fi
    echo "  OK: .env saved (it is git-ignored — never commit it)"
  fi
fi
if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

PROJECT_REF="${SUPABASE_PROJECT_REF:-smfdemimjawohgasedrh}"
SUPABASE_URL="${SUPABASE_URL:-https://$PROJECT_REF.supabase.co}"
for v in SUPABASE_ANON_KEY SUPABASE_SERVICE_ROLE_KEY SUPABASE_DB_PASSWORD; do
  if [ -z "${!v:-}" ]; then
    echo "ERROR: $v is empty in .env. Fill it in with: nano .env   (then run the script again)."
    exit 1
  fi
done

echo ""
echo "This will deploy PulseFit to project: $PROJECT_REF"
echo "Target: $SUPABASE_URL"
if [ "$NONINTERACTIVE" = true ]; then
  echo "(--yes: continuing without asking)"
else
  read -r -p "Continue? [y/N] " answer
  case "$answer" in
    y|Y) ;;
    *) echo "Stopped. Nothing was changed."; exit 0 ;;
  esac
fi

# --- prerequisites ----------------------------------------------------------
for cmd in node npx curl git openssl; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "ERROR: '$cmd' is not installed. Install it, then run this script again."; exit 1; }
done

# Keep secrets out of git.
for entry in .env .deploy-state/; do
  grep -qxF "$entry" .gitignore 2>/dev/null || echo "$entry" >> .gitignore
done

# --- Auto-generate keys -----------------------------------------------------
# The user only fills in the 3 Supabase keys in .env (anon, service_role,
# DB password). Every other secret is generated here, up front, and saved
# back to .env — so the user never has to type one, and a wrong value
# (e.g. a short ENCRYPTION_KEY typed by hand) cannot survive to the seed.
# Existing values are KEPT (never overwritten), because NIGHTLY_JOB_SECRET
# is already embedded in the cron job from an earlier run, and the seed
# passwords must stay the same across re-runs. The one exception is
# ENCRYPTION_KEY, which must be exactly 32 bytes for AES-256: a
# wrong-length value is dropped and regenerated.
echo ""
echo "== Auto-generating keys and saving them in .env =="
# ENCRYPTION_KEY must be exactly 32 bytes for AES-256 (see
# supabase/functions/_shared/crypto.ts: getEncryptionKey throws unless
# the UTF-8 encoding is exactly 32). A wrong-length value (e.g. copied
# from an old setup, or with a stray space) makes the seed fail with
# HTTP 400, and the error only surfaces once the seed reaches the first
# encryptText call — after the branch/plan are created — so an earlier
# failure (like the 42501 grants error) can mask it. If the value in
# .env is not exactly 32 chars, drop it so ensure_generated makes a
# fresh 32-char hex key (openssl rand -hex 16).
# ${#var} is the length operator; it cannot take a :- default, so read the
# value into a plain variable first (empty when unset) and measure that.
_enc_key="${ENCRYPTION_KEY:-}"
if [ "${#_enc_key}" -ne 32 ]; then
  if [ -n "$_enc_key" ]; then
    echo "  NOTE: ENCRYPTION_KEY in .env is ${#_enc_key} chars, not 32 — regenerating it."
  fi
  ENCRYPTION_KEY=""
  if [ -f .env ]; then
    grep -v '^ENCRYPTION_KEY=' .env > "$TMPDIR/.env.tmp" && mv "$TMPDIR/.env.tmp" .env
  fi
fi
ensure_generated ENCRYPTION_KEY "openssl rand -hex 16"
_enc_key="${ENCRYPTION_KEY:-}"
if [ "${#_enc_key}" -ne 32 ]; then
  echo "ERROR: ENCRYPTION_KEY is ${#_enc_key} bytes after generation, must be exactly 32 (AES-256)."
  echo "Check that 'openssl rand -hex 16' works in this shell, delete the ENCRYPTION_KEY line from .env, and re-run."
  exit 1
fi
ensure_generated SEED_TOKEN "openssl rand -hex 16"
ensure_generated NIGHTLY_JOB_SECRET "openssl rand -hex 16"
ensure_generated SEED_OWNER_PASSWORD gen_password
ensure_generated SEED_KIOSK_PASSWORD gen_password
ensure_generated SEED_STAFF_PASSWORD gen_password
ensure_generated SEED_MEMBER_PASSWORD gen_password

# --- Phase 1: project reachable ---------------------------------------------
echo ""
echo "== Phase 1: checking the project =="
code=$(curl -sS -o /dev/null -w "%{http_code}" -H "apikey: $SUPABASE_ANON_KEY" "$SUPABASE_URL/auth/v1/health")
if [ "$code" != "200" ]; then
  echo "ERROR: the project did not answer at $SUPABASE_URL (HTTP $code)."
  if [ "$code" = "401" ] || [ "$code" = "403" ]; then
    echo "The anon key was rejected. Check SUPABASE_ANON_KEY in .env — it must be this project's Publishable key (Supabase Dashboard -> Settings -> API)."
  else
    echo "Check SUPABASE_PROJECT_REF / SUPABASE_URL in .env, and that the project exists."
  fi
  exit 1
fi
echo "  OK: project is reachable"

# --- link the CLI to the project (skip if already linked) -------------------
if [ -f "supabase/.temp/project-ref" ]; then
  echo "  OK: CLI already linked to $(cat supabase/.temp/project-ref)"
else
  echo "Linking the CLI to the project (direct connection, for migrations)..."
  export SUPABASE_DB_PASSWORD
  npx --yes supabase link --project-ref "$PROJECT_REF" --skip-pooler
fi

# --- Phase 2: migrations, in the correct order ------------------------------
echo ""
echo "== Phase 2: running migrations in order (001, 005, 002, 006, 003, 007, 008) =="

# Extensions first, as a real migration file (version 000 sorts before 001).
if [ ! -f supabase/migrations/000_extensions.sql ]; then
  cat > supabase/migrations/000_extensions.sql <<'EOF'
-- PulseFit — migration 000: extensions (created by deploy-pulsefit.sh)
-- Enables pg_cron + pg_net so the 004 cron job can call the nightly Edge Function.
-- Runs first (version 000 sorts before 001). Safe to re-run (IF NOT EXISTS).
CREATE EXTENSION IF NOT EXISTS pg_cron;
CREATE EXTENSION IF NOT EXISTS pg_net;
EOF
  echo "  created supabase/migrations/000_extensions.sql"
fi

# Stage A: 000, 001, 005
if ! step_done "migration-stage-a"; then
  hold_back 002_rls.sql 003_rpc.sql 004_cron.sql 006_otp_expiry.sql 007_app_sessions.sql 008_service_role_grants.sql
  db_push_stage "000 extensions, 001 schema, 005 login attempts, 009 profile photos"
  restore_all
  mark_done "migration-stage-a"
else
  echo "  skip: stage A (already done)"
fi

# Stage B: 002, 006
if ! step_done "migration-stage-b"; then
  hold_back 003_rpc.sql 004_cron.sql 007_app_sessions.sql 008_service_role_grants.sql
  db_push_stage "002 RLS, 006 OTP expiry"
  restore_all
  mark_done "migration-stage-b"
else
  echo "  skip: stage B (already done)"
fi

# Stage C: 003, 007
if ! step_done "migration-stage-c"; then
  hold_back 004_cron.sql
  db_push_stage "003 RPCs, 007 app sessions"
  restore_all
  mark_done "migration-stage-c"
else
  echo "  skip: stage C (already done)"
fi

# Re-apply 003 RPCs when the file changed: `db push` only applies NEW
# migration versions, so an edited 003_rpc.sql (e.g. a new column such
# as members.photo_path from 009) would otherwise never reach the live
# DB — the old manual fix was re-running 003 in the SQL editor. This
# block replaces that manual step. 003 is fully idempotent (CREATE OR
# REPLACE FUNCTION, CREATE SEQUENCE IF NOT EXISTS, REVOKE), so
# re-running it is safe; the hash file makes it a no-op when 003 is
# unchanged. Only 003 gets this treatment — other migrations are not
# verified idempotent, so a changed one still needs a new migration
# (or --clean for a new file).
mkdir -p .deploy-state
CURRENT_003_HASH="$(sha256sum supabase/migrations/003_rpc.sql | awk '{ print $1 }')"
if [ ! -f .deploy-state/003-reapply.hash ] || [ "$(cat .deploy-state/003-reapply.hash)" != "$CURRENT_003_HASH" ]; then
  echo "  003_rpc.sql changed since last deploy — re-applying it..."
  npx --yes supabase migration repair --status reverted 003 --remote --password "$SUPABASE_DB_PASSWORD" || true
  db_push "003 RPCs (re-apply after edit)"
  echo "$CURRENT_003_HASH" > .deploy-state/003-reapply.hash
else
  echo "  skip: 003 RPCs unchanged since last deploy"
fi

# Reload the PostgREST schema cache. (Hosted Supabase also reloads it
# automatically after DDL, so if this step fails it is only a warning.)
if ! step_done "pgrst-reload"; then
  echo "  reloading the PostgREST schema cache..."
  npx --yes supabase db query --remote "NOTIFY pgrst, 'reload schema';" \
    || echo "  NOTE: the reload command did not run — the platform reloads the cache after DDL anyway."
  mark_done "pgrst-reload"
fi

# --- Phase 3: functions ------------------------------------------------------
echo ""
echo "== Phase 3: deploying Edge Functions =="
if [ ! -d "supabase/functions" ] || [ -z "$(ls -A supabase/functions 2>/dev/null)" ]; then
  echo "Functions folder missing — pulling it from GitHub..."
  curl -sS -L -o "$TMPDIR/repo.tar.gz" "https://codeload.github.com/$REPO/tar.gz/refs/heads/$BRANCH"
  tar -xzf "$TMPDIR/repo.tar.gz" -C "$TMPDIR"
  SRC="$TMPDIR/gym_native-$BRANCH/supabase"
  mkdir -p supabase/functions
  cp -r "$SRC/functions/." supabase/functions/
  cp "$SRC/config.toml" supabase/config.toml
  echo "  OK: pulled $(ls -d supabase/functions/*/ | wc -l) function folders from GitHub"
fi
if ! step_done "functions-deploy"; then
  # --import-map: the CLI (v3, no Docker) bundles server-side and does not
  # auto-apply supabase/functions/deno.json, so the bare imports (bcryptjs,
  # @supabase/supabase-js) fail to bundle without it. --use-api forces the
  # server-side bundle explicitly (Docker is not running on this machine).
  npx --yes supabase functions deploy --import-map supabase/functions/deno.json --use-api
  mark_done "functions-deploy"
else
  echo "  skip: functions deploy (already done — delete .deploy-state/functions-deploy.done to force it)"
fi

# --- Phase 4: secrets --------------------------------------------------------
# All 7 long-lived secrets were generated (when missing) and saved to .env
# up front, before Phase 1 — see "Auto-generating keys". Phase 4 only
# pushes those values to the project as Edge Function secrets.
echo ""
echo "== Phase 4: setting Edge Function secrets =="

npx --yes supabase secrets set \
  "SUPABASE_URL=$SUPABASE_URL" \
  "SUPABASE_ANON_KEY=$SUPABASE_ANON_KEY" \
  "SUPABASE_SERVICE_ROLE_KEY=$SUPABASE_SERVICE_ROLE_KEY" \
  "ENCRYPTION_KEY=$ENCRYPTION_KEY" \
  "SEED_TOKEN=$SEED_TOKEN" \
  "SEED_OWNER_PASSWORD=$SEED_OWNER_PASSWORD" \
  "SEED_KIOSK_PASSWORD=$SEED_KIOSK_PASSWORD" \
  "SEED_STAFF_PASSWORD=$SEED_STAFF_PASSWORD" \
  "SEED_MEMBER_PASSWORD=$SEED_MEMBER_PASSWORD" \
  "PUBLIC_URL=${PUBLIC_URL:-$SUPABASE_URL}" \
  "NIGHTLY_JOB_SECRET=$NIGHTLY_JOB_SECRET"
if [ -n "${FRONTEND_URL:-}" ]; then
  npx --yes supabase secrets set "FRONTEND_URL=$FRONTEND_URL"
fi
if [ -n "${REGISTRATION_OTP_TTL_SECONDS:-}" ]; then
  npx --yes supabase secrets set "REGISTRATION_OTP_TTL_SECONDS=$REGISTRATION_OTP_TTL_SECONDS"
fi
echo "  OK: secrets set"

# --- Phase 5: cron job (004, last) -------------------------------------------
echo ""
echo "== Phase 5: creating the nightly cron job (004) =="
# 004 embeds NIGHTLY_JOB_SECRET in the scheduled job, and the nightly-job
# function only accepts that exact secret. A fresh clone generates a NEW
# secret, so the cron job must be re-applied with the CURRENT secret on
# every run — a plain db push is a no-op once 004 is applied, and the old
# job would keep the old secret and fail auth every night. 004 is
# idempotent (it unschedules the old job first), so mark it reverted and
# push it again. If 004 was never applied, the repair fails harmlessly
# and the push applies it for the first time. (A real repair failure —
# wrong password, no network — is caught by the push below, which needs
# the same password and connection.)
cp supabase/migrations/004_cron.sql "$TMPDIR/004_backup.sql"
sed -e "s|<PROJECT_REF>|$PROJECT_REF|g" \
    -e "s|<NIGHTLY_JOB_SECRET>|$NIGHTLY_JOB_SECRET|g" \
    supabase/migrations/004_cron.sql > "$TMPDIR/004_filled.sql"
mv "$TMPDIR/004_filled.sql" supabase/migrations/004_cron.sql
npx --yes supabase migration repair --status reverted 004 --remote --password "$SUPABASE_DB_PASSWORD" || true
db_push "004 cron job"
# Restore the placeholder version right away (the cleanup trap does it too).
cp "$TMPDIR/004_backup.sql" supabase/migrations/004_cron.sql
rm -f "$TMPDIR/004_backup.sql"
mark_done "migration-004"

# --- Phase 6: frontend config + push ----------------------------------------
echo ""
echo "== Phase 6: frontend config =="
if [ -n "${FRONTEND_URL:-}" ]; then
  echo "  FRONTEND_URL is set ($FRONTEND_URL) — already included in the secrets above."
else
  echo "  NOTE: FRONTEND_URL is empty in .env, so the CORS secret was not set."
  echo "  Fill it in after Vercel gives you the URL, then re-run this script."
fi
if [ -f frontend/supabase-config.example.js ]; then
  sed -e "s|https://YOUR_PROJECT_REF.supabase.co|$SUPABASE_URL|g" \
      -e "s|YOUR_ANON_KEY|$SUPABASE_ANON_KEY|g" \
      frontend/supabase-config.example.js > frontend/supabase-config.js
  echo "  OK: frontend/supabase-config.js built from .env"
  if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    # The anon key is public by design (RLS is the real protection), and
    # Vercel deploys from GitHub, so this file must be in the repo.
    # The service_role key is NEVER in this file.
    # Do NOT add [skip ci] to this commit message: Vercel honours it and
    # would skip deploying the very commit that carries the frontend
    # config, leaving the site showing "Supabase is not configured yet".
    # (The GitHub Actions workflow is manual-only, so nothing needs skipping.)
    git add -f frontend/supabase-config.js
    git add supabase/migrations/000_extensions.sql
    git commit -m "Add Supabase frontend config + extensions migration (auto-deploy)" 2>/dev/null || echo "  (nothing new to commit)"
    git push
    echo "  OK: pushed — Vercel will redeploy the frontend"
  else
    echo "  NOTE: not inside a git repo, so the files were built but not pushed."
    echo "  Copy frontend/supabase-config.js and supabase/migrations/000_extensions.sql into your repo and push them yourself."
  fi
else
  echo "  NOTE: frontend/supabase-config.example.js not found — skipped. Build the file by hand (see the deploy guide, Phase 6)."
fi

# --- Phase 7: seed ------------------------------------------------------------
echo ""
echo "== Phase 7: seeding =="
seed_once() {
  curl -sS -o "$TMPDIR/seed-out.json" -w "%{http_code}" -X POST \
    "$SUPABASE_URL/functions/v1/seed" \
    -H "apikey: $SUPABASE_ANON_KEY" \
    -H "Authorization: Bearer $SUPABASE_ANON_KEY" \
    -H "x-seed-token: $SEED_TOKEN" \
    -H "Content-Type: application/json" -d '{}'
}
code=$(seed_once)
if [ "$code" != "201" ]; then
  echo "FAILED: seed returned HTTP $code"
  cat "$TMPDIR/seed-out.json"; echo ""
  exit 1
fi
echo "  first seed run: 201"
cat "$TMPDIR/seed-out.json"; echo ""
code=$(seed_once)
if [ "$code" != "201" ]; then
  echo "FAILED: second seed run returned HTTP $code"
  cat "$TMPDIR/seed-out.json"; echo ""
  exit 1
fi
echo "  second seed run: 201 (same counts = idempotent, passwords not reset)"
cat "$TMPDIR/seed-out.json"; echo ""

# --- Phase 8: smoke checks ----------------------------------------------------
echo ""
echo "== Phase 8: smoke checks =="
npx --yes supabase functions list > "$TMPDIR/fn-list.txt" 2>&1
missing=""
for f in login seed qr-checkin qr-payload register-member renew-member messages invoice-view nightly-job command audit-log profile-photo; do
  grep -q "$f" "$TMPDIR/fn-list.txt" || missing="$missing $f"
done
if [ -n "$missing" ]; then
  echo "FAILED: these functions are missing from the live list:$missing"
  exit 1
fi
echo "  OK: all 12 functions are live"

# Owner sign-in through the login function (proves seed + login + session allowlist).
login_code=$(curl -sS -o "$TMPDIR/login-out.json" -w "%{http_code}" -X POST \
  "$SUPABASE_URL/functions/v1/login" \
  -H "apikey: $SUPABASE_ANON_KEY" \
  -H "Authorization: Bearer $SUPABASE_ANON_KEY" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"owner@gym.com\",\"password\":\"$SEED_OWNER_PASSWORD\"}")
if [ "$login_code" != "200" ] || ! grep -q "access_token" "$TMPDIR/login-out.json"; then
  echo "FAILED: owner sign-in returned HTTP $login_code"
  cat "$TMPDIR/login-out.json"; echo ""
  exit 1
fi
echo "  OK: owner@gym.com signed in through the login function (200 + access_token)"

# Direct-grant token must be rejected by the session allowlist (C1 check).
direct_token=$(curl -sS -X POST \
  "$SUPABASE_URL/auth/v1/token?grant_type=password" \
  -H "apikey: $SUPABASE_ANON_KEY" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"owner@gym.com\",\"password\":\"$SEED_OWNER_PASSWORD\"}" \
  | node -e 'let d="";process.stdin.on("data",c=>{d+=c;}).on("end",()=>{try{process.stdout.write(JSON.parse(d).access_token||"");}catch(e){process.stdout.write("");}});')
if [ -z "$direct_token" ]; then
  echo "  NOTE: could not mint a direct-grant token to test with — skipping the 401 check."
else
  code=$(curl -sS -o /dev/null -w "%{http_code}" -X POST \
    "$SUPABASE_URL/functions/v1/login" \
    -H "apikey: $SUPABASE_ANON_KEY" \
    -H "Authorization: Bearer $direct_token" \
    -H "Content-Type: application/json" \
    -d '{"action":"revoke-session"}')
  if [ "$code" != "401" ]; then
    echo "WARNING: direct-grant session was NOT rejected (HTTP $code, expected 401)."
    echo "The session allowlist may not be active — check the 007 migration and the login function logs."
  else
    echo "  OK: direct-grant session rejected with 401 (session allowlist working)"
  fi
fi

# --- done ---------------------------------------------------------------------
echo ""
echo "================ DEPLOY FINISHED ================"
echo "Seed accounts (passwords are also saved in .env):"
echo "  owner:  owner@gym.com  / \$SEED_OWNER_PASSWORD"
echo "  kiosk:  kiosk@gym.com  / \$SEED_KIOSK_PASSWORD"
echo "  staff:  staff@gym.com  / \$SEED_STAFF_PASSWORD"
echo "  member: member@gym.com / \$SEED_MEMBER_PASSWORD"
echo ""
echo "Still to do by hand (from the deploy guide):"
echo "  1. Dashboard -> Authentication -> Sign In / Providers -> Email:"
echo "     minimum password length 12 + lowercase + uppercase + digits + symbols."
echo "  2. Dashboard -> Authentication -> URL Configuration: set the Site URL"
echo "     and Redirect URLs to your Vercel URL once you have it."
echo "  3. The rest of the Phase 8 checklist: sign in as each role, check Maya"
echo "     sees zero of Aarav's rows, kiosk sees zero member rows, 6 wrong"
echo "     passwords get rate-limited, and a guest pass fails on second redeem."
