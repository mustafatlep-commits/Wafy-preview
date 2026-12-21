// WAFY branch staff invitation endpoint.
// Deploy only together with the reviewed branch_members migration and invite-acceptance UI.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.49.1";

const ALLOWED_ORIGINS = new Set([
  "https://mustafatlep-commits.github.io",
]);

const corsHeaders = (origin: string | null) => ({
  "Access-Control-Allow-Origin": origin && ALLOWED_ORIGINS.has(origin)
    ? origin
    : "https://mustafatlep-commits.github.io",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
});

const json = (status: number, body: Record<string, unknown>, origin: string | null) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders(origin), "Content-Type": "application/json" },
  });

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin");

  if (origin && !ALLOWED_ORIGINS.has(origin)) {
    return json(403, { error: "Origin not allowed" }, origin);
  }

  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders(origin) });
  }

  if (req.method !== "POST") {
    return json(405, { error: "Method not allowed" }, origin);
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const appUrl = Deno.env.get("WAFY_APP_URL") ??
    "https://mustafatlep-commits.github.io/Wafy-preview/";

  if (!supabaseUrl || !anonKey || !serviceRoleKey) {
    return json(500, { error: "Server configuration is incomplete" }, origin);
  }

  // Fail closed before creating an Auth user or changing membership if the
  // callback URL is not the one application origin/path this function serves.
  let inviteBaseUrl: URL;
    const consumeInviteLimit = async (scope: string, subject: string, limit: number) => {
      const { data, error } = await adminClient.rpc("wafy_consume_invitation_rate_limit", {
        p_scope: scope,
        p_subject: subject,
        p_limit: limit,
        p_window_seconds: 3600,
      });
      if (error) throw new Error("Invitation rate-limit service is unavailable");
      return data === true;
    };


  try {
    inviteBaseUrl = new URL(appUrl);
  } catch (_error) {
    return json(500, { error: "The invitation redirect URL is invalid" }, origin);
  }
  if (
    inviteBaseUrl.protocol !== "https:" ||
    inviteBaseUrl.origin !== "https://mustafatlep-commits.github.io" ||
    !["/Wafy-preview", "/Wafy-preview/"].includes(inviteBaseUrl.pathname) ||
    inviteBaseUrl.username !== "" ||
    inviteBaseUrl.password !== "" ||
    inviteBaseUrl.search !== "" ||
    inviteBaseUrl.hash !== ""
  ) {
    return json(500, { error: "The invitation redirect URL is not an approved WAFY callback" }, origin);
  }
  inviteBaseUrl.pathname = "/Wafy-preview/";

  const authorization = req.headers.get("authorization");
  if (!authorization?.startsWith("Bearer ")) {
    return json(401, { error: "Authentication required" }, origin);
  }

  const callerClient = createClient(supabaseUrl, anonKey, {
    global: { headers: { Authorization: authorization } },
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const adminClient = createClient(supabaseUrl, serviceRoleKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  try {
    const { data: callerData, error: callerError } = await callerClient.auth.getUser();
    const caller = callerData.user;
    if (callerError || !caller) {
      return json(401, { error: "Invalid or expired session" }, origin);
    }


    const payload = await req.json();
    const branchId = typeof payload?.branch_id === "string" ? payload.branch_id : "";
    const email = typeof payload?.email === "string"
      ? payload.email.trim().toLowerCase()
      : "";
    const requestedRole = payload?.role;

    const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
    const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

    if (!uuidPattern.test(branchId) || !emailPattern.test(email) || email.length > 320) {
      return json(400, { error: "Enter a valid branch and email address" }, origin);
    }
    if (requestedRole !== "manager" && requestedRole !== "staff") {
      return json(400, { error: "Role must be manager or staff" }, origin);
    }
    if (email === (caller.email ?? "").toLowerCase()) {
      return json(400, { error: "You cannot invite your own account as branch staff" }, origin);
    }

    const { data: branch, error: branchError } = await adminClient
      .from("branches")
      .select("id, business_id, is_active")
      .eq("id", branchId)
      .maybeSingle();

    if (branchError || !branch || !branch.is_active) {
      return json(404, { error: "Branch not found or inactive" }, origin);
    }

    const [platformResult, businessResult, branchMemberResult] = await Promise.all([
      adminClient.from("platform_admins").select("user_id")
        .eq("user_id", caller.id).maybeSingle(),
      adminClient.from("business_members").select("role, is_active")
        .eq("business_id", branch.business_id)
        .eq("user_id", caller.id).eq("is_active", true).maybeSingle(),
      adminClient.from("branch_members").select("role, is_active")
        .eq("branch_id", branchId)
        .eq("user_id", caller.id).eq("is_active", true).maybeSingle(),
    ]);

    if (platformResult.error || businessResult.error || branchMemberResult.error) {
      return json(500, { error: "Could not verify your permissions" }, origin);
    }

    const isPlatformAdmin = Boolean(platformResult.data);
    const businessRole = businessResult.data?.role;
    const isBusinessAdmin = ["owner", "admin"].includes(businessRole ?? "");
    const isBranchManager = branchMemberResult.data?.role === "manager";

    if (!isPlatformAdmin && !isBusinessAdmin && !isBranchManager) {
      return json(403, { error: "You cannot manage staff for this branch" }, origin);
    }
    if (isBranchManager && !isPlatformAdmin && !isBusinessAdmin && requestedRole !== "staff") {
      return json(403, { error: "Branch managers can invite staff only" }, origin);
    }

 
    // Persistent server-side throttles: 10 invitations per inviter/hour and
    // 3 attempts for the same target email/hour. Fail closed if SQL migration
    // has not yet been applied.
    if (!await consumeInviteLimit("branch_inviter", caller.id, 10)) {
      return json(429, { error: "Invitation limit reached for this account. Try again later." }, origin);
    }
    if (!await consumeInviteLimit("branch_target", email, 3)) {
      return json(429, { error: "This email has received too many invitations. Try again later." }, origin);
    }

    // Resolve the Auth account first. For a new or safely replaceable legacy
    // pending account, inviteUserByEmail creates it and sends the invitation.
    let targetUser: { id: string; email?: string; email_confirmed_at?: string | null; phone_confirmed_at?: string | null; confirmed_at?: string | null; user_metadata?: Record<string, unknown> } | null = null;
    let userListComplete = false;
    for (let page = 1; page <= 20; page++) {
      const { data, error } = await adminClient.auth.admin.listUsers({
        page,
        perPage: 1000,
      });
      if (error) {
        return json(500, { error: "Could not look up the invited account" }, origin);
      }
      const match = data.users.find((u) => (u.email ?? "").toLowerCase() === email);
      if (match) {
        targetUser = {
          id: match.id,
          email: match.email ?? undefined,
          email_confirmed_at: match.email_confirmed_at ?? null,
          phone_confirmed_at: match.phone_confirmed_at ?? null,
          confirmed_at: match.confirmed_at ?? null,
          user_metadata: match.user_metadata ?? {},
        };
        break;
      }
      if (data.users.length < 1000) {
        userListComplete = true;
        break;
      }
    }
    if (!targetUser && !userListComplete) {
      return json(503, { error: "Could not safely complete the account lookup; try again later" }, origin);
    }

    const targetIsConfirmed = Boolean(
      targetUser &&
      (targetUser.confirmed_at || targetUser.email_confirmed_at || targetUser.phone_confirmed_at)
    );
    let invitationSent = false;
    let invitationNeeded = !targetIsConfirmed;

    // Existing unconfirmed WAFY branch accounts are never deleted. Once the
    // caller's requested business/branch access checks pass below, resend using
    // Auth's invite endpoint; if the deployed Auth version rejects it, fail
    // without changing the existing account or membership.
    let resendExistingPendingInvite = false;
    if (targetUser && !targetIsConfirmed) {
      if (targetUser.user_metadata?.wafy_invitation !== "branch_staff") {
        return json(409, {
          error: "This email belongs to an existing unconfirmed account. Resolve its pending invitation before assigning branch access.",
          invitation_sent: false,
        }, origin);
      }
      resendExistingPendingInvite = true;
    }

    if (!targetUser) {
      const inviteUrl = new URL(inviteBaseUrl.toString());
      inviteUrl.searchParams.set("wafy_flow", "branch_invite");
      const { data: invited, error: inviteError } = await adminClient.auth.admin.inviteUserByEmail(email, {
        data: { wafy_invitation: "branch_staff" },
        redirectTo: inviteUrl.toString(),
      });
      if (inviteError || !invited.user) {
        return json(409, {
          error: "Supabase Auth could not send the invitation or create its pending account. No branch access was granted.",
          invitation_sent: false,
        }, origin);
      }
      targetUser = {
        id: invited.user.id,
        email: invited.user.email ?? email,
        email_confirmed_at: invited.user.email_confirmed_at ?? null,
        phone_confirmed_at: invited.user.phone_confirmed_at ?? null,
        confirmed_at: invited.user.confirmed_at ?? null,
        user_metadata: invited.user.user_metadata ?? {},
      };
      invitationSent = true;
      invitationNeeded = true;
    }

    const { data: existingBusinessMembership, error: existingMembershipError } = await adminClient
      .from("business_members")
      .select("id")
      .eq("business_id", branch.business_id)
      .eq("user_id", targetUser.id)
      .maybeSingle();
    if (existingMembershipError) {
      return json(500, { error: "Could not verify the invited account's business access", invitation_sent: invitationSent }, origin);
    }
    if (existingBusinessMembership) {
      return json(409, { error: "This account already has business-wide access and cannot be added as branch-only staff", invitation_sent: invitationSent }, origin);
    }

    const { data: existingBusinessBranchMembership, error: existingBusinessBranchMembershipError } = await adminClient
      .from("branch_members")
      .select("branch_id")
      .eq("business_id", branch.business_id)
      .eq("branch_id", branchId)
      .eq("user_id", targetUser.id)
      .maybeSingle();
    if (existingBusinessBranchMembershipError) {
      return json(500, { error: "Could not verify the invited account's existing branch access", invitation_sent: invitationSent }, origin);
    }

    // A confirmed account may be assigned to another branch only if it is
    // already a branch member of this same business. This preserves the
    // one-account/multiple-branches model without silently enrolling strangers.
    if (targetIsConfirmed && !existingBusinessBranchMembership) {
      // Existing confirmed WAFY users accept branch access from their own
      // authenticated session. Never attach them directly from an inviter's
      // service-role request.
      const { error: expireOldInvitationError } = await adminClient
        .from("wafy_branch_invitations")
        .update({ status: "expired" })
        .eq("branch_id", branchId)
        .eq("user_id", targetUser.id)
        .eq("status", "pending")
        .lte("expires_at", new Date().toISOString());
      if (expireOldInvitationError) {
        return json(500, { error: "تعذر إغلاق الدعوة المنتهية قبل إنشاء دعوة جديدة.", invitation_sent: false }, origin);
      }
      const invitationPayload = {
        business_id: branch.business_id,
        branch_id: branchId,
        user_id: targetUser.id,
        invited_email: email,
        role: requestedRole,
        invited_by: caller.id,
        status: "pending",
        expires_at: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString(),
        accepted_at: null,
      };
      let { data: pendingInvite, error: pendingInviteError } = await adminClient
        .from("wafy_branch_invitations")
        .insert(invitationPayload)
        .select("id")
        .single();
      // A concurrent request may have inserted the pending invitation first.
      // Reuse only that still-pending row; never overwrite accepted history.
      if (pendingInviteError) {
        const { data: existingPending, error: existingPendingError } = await adminClient
          .from("wafy_branch_invitations")
          .select("id,role")
          .eq("branch_id", branchId)
          .eq("user_id", targetUser.id)
          .eq("status", "pending")
          .gt("expires_at", new Date().toISOString())
          .maybeSingle();
        if (existingPendingError || !existingPending || existingPending.role !== requestedRole) {
          return json(409, { error: "توجد دعوة معلقة لهذا الحساب بدور مختلف أو تعارض متزامن. انتظر حسم الدعوة الحالية قبل إنشاء أخرى.", invitation_sent: false }, origin);
        }
        // Reuse the existing same-role invitation without changing its issuer,
        // role, or expiry; concurrent inviters cannot overwrite one another.
        pendingInvite = { id: existingPending.id };
        pendingInviteError = null;
      }
      if (pendingInviteError || !pendingInvite) {
        return json(500, {
          error: "تعذر حفظ دعوة الحساب الحالي. لم تُمنح أي صلاحية.",
          invitation_sent: false,
        }, origin);
      }
      return json(200, {
        success: true,
        invitation_sent: false,
        invitation_pending: true,
        acceptance_required: true,
        invitation_id: pendingInvite.id,
        message: "تم تسجيل الدعوة. سيجد صاحب الحساب الدعوة داخل WAFY ويحتاج إلى قبولها بنفسه قبل تفعيل صلاحية الفرع.",
      }, origin);
    }
    const { data: previousMembership, error: previousMembershipError } = await adminClient
      .from("branch_members")
      .select("role,is_active")
      .eq("business_id", branch.business_id)
      .eq("branch_id", branchId)
      .eq("user_id", targetUser.id)
      .maybeSingle();
    if (previousMembershipError) {
      return json(500, { error: "Could not inspect the account's existing branch assignment", invitation_sent: invitationSent }, origin);
    }
    if (isBranchManager && !isPlatformAdmin && !isBusinessAdmin &&
      previousMembership?.role === "manager") {
      return json(403, { error: "Branch managers cannot modify another branch manager", invitation_sent: invitationSent }, origin);
    }

    if (resendExistingPendingInvite) {
      const inviteUrl = new URL(inviteBaseUrl.toString());
      inviteUrl.searchParams.set("wafy_flow", "branch_invite");
      const { data: invited, error: inviteError } = await adminClient.auth.admin.inviteUserByEmail(email, {
        data: { wafy_invitation: "branch_staff" },
        redirectTo: inviteUrl.toString(),
      });
      const invitedUserMatchesTarget = Boolean(invited?.user?.id && invited.user.id === targetUser.id);
      if (inviteError || !invitedUserMatchesTarget) {
        return json(409, {
          error: "Supabase Auth could not resend the pending branch invitation. No membership changes were made.",
          invitation_sent: false,
        }, origin);
      }
      invitationSent = true;
    }

    // Existing memberships are changed only through the caller-authenticated
    // SECURITY DEFINER RPC, which serializes role changes and rechecks the
    // inviter's authority. New memberships use a plain server-side INSERT:
    // a concurrent assignment fails on the unique key instead of overwriting it.
    let assignedMembershipId: string | null = null;
    let assignmentError: { message?: string } | null = null;
    if (previousMembership) {
      const { data: updatedMembership, error: updateError } = await callerClient.rpc(
        "wafy_manage_branch_member",
        {
          p_branch_id: branchId,
          p_user_id: targetUser.id,
          p_role: requestedRole,
          p_is_active: true,
        },
      );
      if (updateError || !updatedMembership?.success || !updatedMembership?.membership_id) {
        assignmentError = updateError ?? { message: "Existing branch membership update was not confirmed" };
      } else {
        assignedMembershipId = updatedMembership.membership_id;
      }
    } else {
      const { data: insertedMembership, error: insertError } = await adminClient
        .from("branch_members")
        .insert({
          business_id: branch.business_id,
          branch_id: branchId,
          user_id: targetUser.id,
          role: requestedRole,
          is_active: true,
        })
        .select("id")
        .single();
      if (insertError || !insertedMembership) {
        assignmentError = insertError ?? { message: "Branch membership insert was not confirmed" };
      } else {
        assignedMembershipId = insertedMembership.id;
      }
    }

    if (assignmentError || !assignedMembershipId) {
      if (invitationSent) {
        return json(200, {
          success: false,
          assignment_ready: false,
          invitation_sent: true,
          warning: "تم قبول إرسال الدعوة عبر Supabase، لكن لم يكتمل ربط الموظف بالفرع. احتفظ بالبريد وأعد المحاولة بعد معالجة الخطأ؛ لم نحذف حسابه.",
          error: assignmentError?.message || "Branch membership assignment was not confirmed",
        }, origin);
      }
      return json(409, {
        error: "The account could not be assigned to this branch.",
        invitation_sent: false,
      }, origin);
    }
    const rpcData = {
      success: true,
      membership_id: assignedMembershipId,
    };

    // The invite API has already created the Auth user and accepted the
    // invitation email before membership assignment. Never delete that account
    // if assignment fails: the recipient may already have received the link.
    return json(200, {
      success: true,
      invitation_sent: invitationSent,
      invitation_pending: invitationNeeded,
      membership: rpcData,
    }, origin);
  } catch (_error) {
    return json(400, { error: "Invalid request or invitation could not be processed" }, origin);
  }
});
