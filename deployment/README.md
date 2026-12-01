# Deployment

Everything needed to deploy the PulseFit demo lives here and in the repo root.

## Files

| File | What it is |
|---|---|
| `deploy-pulsefit.sh` (repo root) | The deploy script. Runs everything: migrations, functions, secrets, cron, frontend config, seed, smoke checks. |
| `deployment/deploy-demo.yml` | The GitHub Actions workflow (manual trigger only, never on push). Runs `deploy-pulsefit.sh --yes`. |
| `deployment/local-deploy.sh` | Local deployment entry point. Runs `deploy-pulsefit.sh` from the repo root. |
| `import-members.mjs`, `members-template.csv`, `import-members.md` (repo root) | Member import (separate from deploy). |

## Deploy locally

```bash
bash deployment/local-deploy.sh
```

Interactive: asks for the 3 `.env` values if missing, then asks to confirm.
Or run `bash deploy-pulsefit.sh` directly from the repo root — same thing.
Add `--yes` for non-interactive (all values must already be set).

## Deploy from GitHub Actions

The workflow file lives here because the app used to push to the repo cannot
create files under `.github/workflows/` (GitHub returns 403). To activate it,
copy it into place — either on the GitHub website (Add file → Create new file
→ `.github/workflows/deploy-demo.yml`, paste the contents) or from a local clone:

```bash
mkdir -p .github/workflows
cp deployment/deploy-demo.yml .github/workflows/deploy-demo.yml
git add .github/workflows/deploy-demo.yml
git commit -m "Activate the demo deploy workflow"
git push
```

Then: **Actions → Deploy PulseFit demo → Run workflow** (pick the
`postgres-supabase` branch). It never runs on push.

Before the first Actions run: deploy locally once (that creates the long-lived
secrets in your local `.env`), then copy those 7 values (`ENCRYPTION_KEY`,
`SEED_TOKEN`, `NIGHTLY_JOB_SECRET`, `SEED_OWNER_PASSWORD`, `SEED_KIOSK_PASSWORD`,
`SEED_STAFF_PASSWORD`, `SEED_MEMBER_PASSWORD`) plus the 4 dashboard values
(`SUPABASE_URL` or `SUPABASE_PROJECT_REF`, `SUPABASE_ANON_KEY`,
`SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_DB_PASSWORD`) into the repo's GitHub
Secrets. Optional: `FRONTEND_URL`.

## The two deploys, compared

- **Local** (`deployment/local-deploy.sh`): interactive, `.env` stays on your
  machine, you see the output live. Use for the first deploy.
- **Actions** (`deployment/deploy-demo.yml`): manual trigger only, runs on a
  fresh machine each time, values from GitHub Secrets. Use for repeat deploys
  once the flow is proven locally.
