// PulseFit — member profile photo Edge Function.
//
// GET /functions/v1/profile-photo?member_id=<uuid>
// Auth: Bearer session token — resolved through getCallerProfile, so
// the same session-allowlist pattern as the other functions applies
// (a direct-grant JWT that the login function never issued 401s) and
// the forced-password-change flag is enforced.
//   * member: only their own id (profile.member_id).
//   * staff: can_view_demographics, then the member must hold a
//     membership at one of the caller's branches (M4 pattern from
//     resendWhatsappMessage; owners bypass). Kiosk has no photo
//     access (it lacks can_view_demographics).
//   * 404 'Member not found.' for a bad/unknown id AND for a member
//     outside the caller's branches, so no oracle leaks which
//     members exist or where they belong.
//
// The member's photo_path is stored ENCRYPTED (migration 009 —
// encryptText of `<member_id>.jpg`, same AES-256-CBC scheme as
// email/phone). It is decrypted server-side, the bytes are fetched
// with the service-role Storage client, and the response is the raw
// image/jpeg bytes with `Cache-Control: private, max-age=3600`. The
// response contains NO URL, NO path, and NO storage reference —
// just bytes — so no link is ever dumped on the frontend.
// 404 'Member has no photo.' when the member has no photo, the
// stored value does not decrypt to exactly this member's path, or
// the object is missing from Storage (the frontend shows the
// default initials icon in all three cases).
//
// Reads are not audit-logged: a photo loads once per member row on
// every dashboard hydrate, so audit rows would be pure noise (the
// RPC reads audit one row per query, not one per member).

import type { SupabaseClient } from "@supabase/supabase-js";
import { ApiError, corsHeaders, errorResponse, handleOptions, isValidUuid } from "../_shared/http.ts";
import { getCallerProfile, requirePermission } from "../_shared/auth.ts";
import { getServiceClient } from "../_shared/supabase.ts";
import { decryptText } from "../_shared/crypto.ts";
import { MEMBER_PHOTO_BUCKET, finalPhotoPath } from "../_shared/service.ts";

Deno.serve(async (req: Request) => {
  const options = handleOptions(req);
  if (options) return options;
  try {
    if (req.method !== "GET") {
      throw new ApiError("Method not allowed.", 405);
    }
    const profile = await getCallerProfile(req);
    const url = new URL(req.url);
    const memberId = url.searchParams.get("member_id") || "";
    if (!isValidUuid(memberId)) {
      throw new ApiError("Member not found.", 404);
    }

    const service: SupabaseClient = getServiceClient();

    if (profile.userType === "member") {
      // A member may only fetch their own photo.
      if (profile.member_id !== memberId) {
        throw new ApiError("Member not found.", 404);
      }
    } else {
      // Staff: directory-read permission, then M4 branch scoping
      // (owners bypass; other staff must share a branch with the
      // member via that member's memberships).
      requirePermission(profile, "can_view_demographics");
      if (profile.role !== "owner") {
        const { data: memberships, error: memErr } = await service
          .from("memberships")
          .select("home_branch_id")
          .eq("member_id", memberId);
        if (memErr) throw new ApiError(memErr.message, 500);
        const inScope = (memberships ?? []).some((m: Record<string, unknown>) =>
          profile.branch_ids.includes(String(m.home_branch_id))
        );
        if (!inScope) throw new ApiError("Member not found.", 404);
      }
    }

    const { data: member, error: memberErr } = await service
      .from("members")
      .select("_id, photo_path")
      .eq("_id", memberId)
      .maybeSingle();
    if (memberErr) throw new ApiError(memberErr.message, 500);
    if (!member || !member.photo_path) {
      throw new ApiError("Member has no photo.", 404);
    }

    // The stored value is ciphertext (encryptText of `<member_id>.jpg`).
    // Decrypt server-side and verify it is exactly this member's path —
    // a stored value pointing anywhere else is treated as no photo.
    let objectPath: string;
    try {
      objectPath = await decryptText(String(member.photo_path));
    } catch (_e) {
      throw new ApiError("Member has no photo.", 404);
    }
    if (objectPath !== finalPhotoPath(memberId)) {
      throw new ApiError("Member has no photo.", 404);
    }

    const { data: blob, error: dlErr } = await service.storage
      .from(MEMBER_PHOTO_BUCKET)
      .download(objectPath);
    if (dlErr || !blob) {
      console.error(
        "[profile-photo] Storage download failed for member",
        memberId,
        dlErr ? dlErr.message : "empty response",
      );
      throw new ApiError("Member has no photo.", 404);
    }

    return new Response(blob, {
      status: 200,
      headers: {
        "Content-Type": "image/jpeg",
        "Cache-Control": "private, max-age=3600",
        ...corsHeaders(req),
      },
    });
  } catch (err) {
    return errorResponse(req, err);
  }
});
