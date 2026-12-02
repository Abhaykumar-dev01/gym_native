// ============================================================================
// PulseFit — Supabase configuration (EXAMPLE — copy, don't edit this file)
// ============================================================================
// 1. Copy this file to `supabase-config.js` in the same folder:
//        cp supabase-config.example.js supabase-config.js
// 2. Fill in the two values below in supabase-config.js.
// 3. Never commit supabase-config.js — it holds your project's anon key.
//    (Add it to .gitignore if this folder is ever put under git.)
//
// Where to find the values:
//   Supabase dashboard (https://supabase.com/dashboard) -> open your project
//   -> Project Settings (gear icon, bottom left) -> API
//   - "Project URL"            -> PULSEFIT_SUPABASE_URL
//     (looks like https://abcdefghijklm.supabase.co)
//   - "anon public" API key    -> PULSEFIT_SUPABASE_ANON_KEY
//     (a long JWT starting with "eyJ...". This key is safe to ship in a
//     browser app: it only grants what your Row Level Security policies
//     allow. Never paste the "service_role" key here — it bypasses RLS.)
//
// These globals must be defined BEFORE supabase-client.js loads.
// Load order in every HTML page:
//   supabase-config.js -> supabase-js UMD (CDN) -> supabase-client.js
//   -> the page's own script (login.js / kisok.js / *_dashboard.js)

window.PULSEFIT_SUPABASE_URL = 'https://smfdemimjawohgasedrh.supabase.co';
window.PULSEFIT_SUPABASE_ANON_KEY = 'sb_publishable_cW9bK78hXldyBZaDbmJOyw_xRYYoRi7';
