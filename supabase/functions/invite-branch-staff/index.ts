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
    let createdPendingUserId: string | null = null;
    let pendingBranchId: string | null = null;
    const cleanupCreatedPendingUser = async () => {
      if (!createdPendingUserId) return;
      // Never delete an Auth user if the branch assignment may already have
      // committed (for example, if the RPC response was interrupted).
      if (pendingBranchId) {
        const { data: assignment, error: assignmentCheckError } = await adminClient
          .from("branch_members").select("user_id")
          .eq("branch_id", pendingBranchId).eq("user_id", createdPendingUserId).maybeSingle();
        if (assignmentCheckError || assignment) {
          createdPendingUserId = null;
          return;
        }
      }
      const pendingId = createdPendingUserId;
      const { error } = await adminClient.auth.admin.deleteUser(pendingId);
      if (!error) createdPendingUserId = null;
    };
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
    pendingBranchId = branchId;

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

    // Resolve the account without sending mail yet. Creating an unconfirmed Auth
    // user does not send an email; branch membership is committed before invitation.
    let targetUser: { id: string; email?: string; email_confirmed_at?: string | null; phone_confirmed_at?: string | null; confirmed_at?: string | null } | null = null;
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
    let invitationNeeded = !targetIsConfirmed;
    if (!targetUser) {
      const { data: created, error: createError } = await adminClient.auth.admin.createUser({
        email,
        email_confirm: false,
        user_metadata: { wafy_invitation: "branch_staff" },
      });
      if (createError || !created.user) {
        return json(409, {
          error: "Could not prepare the invited account. Retry the invitation; no email was sent.",
        }, origin);
      }
      createdPendingUserId = created.user.id;
      targetUser = {
        id: created.user.id,
        email: created.user.email ?? email,
        email_confirmed_at: created.user.email_confirmed_at ?? null,
        phone_confirmed_at: created.user.phone_confirmed_at ?? null,
        confirmed_at: created.user.confirmed_at ?? null,
      };
      invitationNeeded = true;
    }

    const { data: existingBusinessMembership, error: existingMembershipError } = await adminClient
      .from("business_members")
      .select("id")
      .eq("business_id", branch.business_id)
      .eq("user_id", targetUser.id)
      .maybeSingle();
    if (existingMembershipError) {
      await cleanupCreatedPendingUser();
      return json(500, { error: "Could not verify the invited account's business access" }, origin);
    }
    if (existingBusinessMembership) {
      await cleanupCreatedPendingUser();
      return json(409, { error: "This account already has business-wide access and cannot be added as branch-only staff" }, origin);
    }

    const { data: existingBusinessBranchMembership, error: existingBusinessBranchMembershipError } = await adminClient
      .from("branch_members")
      .select("branch_id")
      .eq("business_id", branch.business_id)
      .eq("user_id", targetUser.id)
      .limit(1)
      .maybeSingle();
    if (existingBusinessBranchMembershipError) {
      await cleanupCreatedPendingUser();
      return json(500, { error: "Could not verify the invited account's existing branch access" }, origin);
    }

    // A confirmed account may be assigned to another branch only if it is
    // already a branch member of this same business. This preserves the
    // one-account/multiple-branches model without silently enrolling strangers.
    if (targetIsConfirmed && !existingBusinessBranchMembership) {
      return json(409, {
        error: "This email already has an active WAFY account but is not a member of this business. The account owner must accept a branch invitation before access can be granted.",
        invitation_sent: false,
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
      await cleanupCreatedPendingUser();
      return json(500, { error: "Could not inspect the account's existing branch assignment" }, origin);
    }
    if (isBranchManager && !isPlatformAdmin && !isBusinessAdmin &&
      previousMembership?.role === "manager") {
      return json(403, { error: "Branch managers cannot modify another branch manager" }, origin);
    }

    // First commit the exact branch assignment. Only after it succeeds do we
    // ask Supabase Auth to send the invitation email.
    // Create/update the assignment only after the caller, target account,
    // business boundary, role, and invitation eligibility have been verified.
    // Use the server-side service-role client so the browser-callable membership
    // RPC can remain update-only and cannot be abused to enroll arbitrary users.
    const { data: assignedMembership, error: assignmentError } = await adminClient
      .from("branch_members")
      .upsert({
        business_id: branch.business_id,
        branch_id: branchId,
        user_id: targetUser.id,
        role: requestedRole,
        is_active: true,
      }, { onConflict: "branch_id,user_id" })
      .select("id")
      .single();

    if (assignmentError || !assignedMembership) {
      await cleanupCreatedPendingUser();
      return json(409, {
        error: "The account could not be assigned to this branch. No invitation email was sent.",
        invitation_sent: false,
      }, origin);
    }
    const rpcData = {
      success: true,
      membership_id: assignedMembership.id,
    };

    // The branch assignment is committed. From this point onward the pending
    // Auth user must be retained even if email delivery is ambiguous.
    createdPendingUserId = null;

    if (invitationNeeded) {
      const inviteUrl = new URL(inviteBaseUrl.toString());
      inviteUrl.searchParams.set("wafy_flow", "branch_invite");
      const { error: inviteError } = await adminClient.auth.admin.inviteUserByEmail(email, {
        redirectTo: inviteUrl.toString(),
      });

      if (inviteError) {
        // Keep the authorized assignment: an email provider/network error can
        // be ambiguous, and the invite may have been delivered despite the error.
        // A retry safely issues a fresh invite to the same unconfirmed account.
        return json(200, {
          success: true,
          invitation_sent: "unknown",
          assignment_ready: true,
          warning: "تم تعيين الموظف للفرع، لكن تعذر تأكيد وصول رسالة الدعوة. راجع إعدادات البريد ثم أعد المحاولة عند الحاجة.",
        }, origin);
      }
    }

    return json(200, {
      success: true,
      invitation_sent: invitationNeeded,
      membership: rpcData,
    }, origin);
  } catch (_error) {
    try { await cleanupCreatedPendingUser(); } catch (_cleanupError) { /* retain original failure */ }
    return json(400, { error: "Invalid request or invitation could not be processed" }, origin);
  }
});
