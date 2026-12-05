-- PulseFit — migration 009: member profile photos (encrypted path, service-role-only Storage)
-- Run after 008_service_role_grants.sql. Safe to re-run: every statement uses
-- IF NOT EXISTS / ON CONFLICT DO NOTHING / DROP POLICY IF EXISTS / DROP FUNCTION IF EXISTS.
--
-- DESIGN (differs from the unapplied 008 draft in
-- files/pulsefit-profile-photos/ — that draft is superseded, do not apply it):
--   * Photos live in Supabase Storage, NOT in the database. Only the
--     ENCRYPTED object path is stored, in members.photo_path
--     (AES-256-CBC via _shared/crypto.ts encryptText — the same scheme
--     as email/phone — format `iv_hex:cipher_hex`). The plaintext path
--     `<member_id>.jpg` NEVER leaves the server.
--   * Bucket `member-photos` is PRIVATE. The frontend NEVER talks to
--     Storage directly: uploads go through the register-member /
--     command Edge Functions (service-role client) and downloads go
--     through the profile-photo Edge Function, which returns raw
--     image/jpeg bytes — no URL, no path, no signed URL ever reaches
--     the browser. So there are NO client Storage policies at all:
--     with RLS on and no matching policy, an authenticated client
--     cannot read, upload, or delete anything in this bucket; the
--     service-role client bypasses RLS.
--   * One photo per member, at a fixed path: `<member_id>.jpg`
--     (re-upload overwrites it — Storage upsert). The server derives
--     the path from the member id; the client never supplies a path.
--   * The client resizes to 200x200 JPEG (quality 0.8) before upload,
--     ~50-100 KB per photo. At 1,200 members that is ~120 MB of the 1 GB
--     free storage cap; the database (500 MB) is untouched. The bucket
--     also has a 1 MB file-size cap and JPEG-only MIME allowlist as a
--     safety net — the resize is the real size control.
--   * No CHECK constraint on photo_path: Postgres has no
--     ADD CONSTRAINT IF NOT EXISTS, so a re-runnable migration cannot
--     add one idempotently. The format is enforced server-side in the
--     Edge Functions instead (decode + JPEG-magic + size validation,
--     path derived from the member id).

-- 1. The column: the ENCRYPTED object path inside the member-photos bucket.
ALTER TABLE public.members ADD COLUMN IF NOT EXISTS photo_path text;

-- 2. The bucket: private, JPEG only, 1 MB cap (the client resizes to
-- ~100 KB first; the cap is a safety net, not the size control).
INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES ('member-photos', 'member-photos', false, 1048576, ARRAY['image/jpeg'])
ON CONFLICT (id) DO NOTHING;

-- 3. RLS on the objects table: RLS is already enabled on
-- storage.objects by default in Supabase, so there is nothing to
-- enable here — and the SQL editor's postgres role cannot ALTER
-- that table anyway (it is owned by supabase_storage_admin, so
-- ALTER raises 42501 "must be owner of table objects"). NO policies
-- are created for this bucket: with RLS on and no matching policy,
-- the authenticated role gets nothing in member-photos. The
-- service-role Edge Functions bypass RLS. Deliberately no GRANT
-- here either — storage.objects already carries Supabase's default
-- grants, and a grant without a policy admits nothing under RLS.

-- 4. Defensive cleanup: drop the client policies (and helper) from the
-- unapplied 008 draft, in case they were ever applied by hand. They
-- must not exist in the service-role-only design — a client policy
-- would let the browser read or upload photos directly, bypassing
-- the profile-photo function and its branch scoping.
DROP POLICY IF EXISTS member_photos_owner_all ON storage.objects;
DROP POLICY IF EXISTS member_photos_select_staff_branch ON storage.objects;
DROP POLICY IF EXISTS member_photos_select_own ON storage.objects;
DROP POLICY IF EXISTS member_photos_insert_staff ON storage.objects;
DROP POLICY IF EXISTS member_photos_update_staff ON storage.objects;
DROP POLICY IF EXISTS member_photos_delete_owner ON storage.objects;
DROP FUNCTION IF EXISTS public._photo_member_id(text);
