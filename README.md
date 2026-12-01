# PulseFit (gym_native) — Supabase-native

Gym management platform: member management, dues, renewals, attendance
(QR check-in), owner dashboard, WhatsApp registration/renewal
confirmations. No Express, no Render, no MongoDB.

- **Backend:** Supabase — Postgres (`supabase/migrations/`), Row Level
  Security, RPC functions, Supabase Auth, Edge Functions
  (`supabase/functions/`, Deno/TypeScript). See `SUPABASE_BACKEND.md`.
- **Frontend:** plain HTML + vanilla JS + Tailwind CDN (`frontend/`),
  talks to Supabase directly. Copy
  `frontend/supabase-config.example.js` to `supabase-config.js` and fill
  in the project URL + anon key.
- **Audit:** `AUDIT.md` — migration audit, test cases, and §8 for the
  Supabase-native rewrite.
