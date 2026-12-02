-- PulseFit — migration 000: extensions (created by deploy-pulsefit.sh)
-- Enables pg_cron + pg_net so the 004 cron job can call the nightly Edge Function.
-- Runs first (version 000 sorts before 001). Safe to re-run (IF NOT EXISTS).
CREATE EXTENSION IF NOT EXISTS pg_cron;
CREATE EXTENSION IF NOT EXISTS pg_net;
