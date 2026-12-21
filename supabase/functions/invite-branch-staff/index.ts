// Issue a branch invitation without granting membership before acceptance.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.49.1";

const APP_URL = Deno.env.get("WAFY_APP_URL") ?? "https://mustafatlep-commits.github.io/Wafy-preview/";
const ALLOWED_ORIGIN = "https://mustafatlep-commits.github.io";
const corsHeaders = (origin: string | null) => ({
  "Access-Control-Allow-Origin": origin === ALLOWED_ORIGIN ? origin : ALLOWED_ORIGIN,
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
});
const json = (status: number, body: Record<string, unknown>, origin: string | null) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders(origin), "Content-Type": "application/json" },
  });
const sha256Hex = async (value: string): Promise<string> => {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
};
const randomToken = (): string => {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
};
const approvedAppUrl = (): URL => {
  const url = new URL(APP_URL);
  if (url.protocol !== "https:" || url.origin !== ALLOWED_ORIGIN ||
      !["/Wafy-preview", "/Wafy-preview/"].includes(url.pathname) ||
      url.username || url.password || url.search || url.hash) {
    throw new Error("The WAFY invitation callback URL is not approved");
  }
  url.pathname = "/Wafy-preview/";
  return url;
};

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin");
  if (origin && origin !== ALLOWED_ORIGIN) return json(403, { error: "Origin not allowed" }, origin);
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders(origin) });
  if (req.method !== "POST") return json(405, { error: "Method not allowed" }, origin);

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!supabaseUrl || !anonKey || !serviceRoleKey) {
    return json(500, { error: "Server configuration is incomplete" }, origin);
  }

  const authorization = req.headers.get("authorization");
  if (!authorization?.startsWith("Bearer ")) return json(401, { error: "Authentication required" }, origin);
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
    if (callerError || !caller || !caller.email) return json(401, { error: "Invalid or expired session" }, origin);

    let payload: { branch_id?: unknown; email?: unknown; role?: unknown };
    try { payload = await req.json(); } catch { return json(400, { error: "Invalid request body" }, origin); }
    const branchId = typeof payload.branch_id === "string" ? payload.branch_id.trim() : "";
    const email = typeof payload.email === "string" ? payload.email.trim().toLowerCase() : "";
    const requestedRole = payload.role;
    const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
    const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!uuidPattern.test(branchId) || !emailPattern.test(email) || email.length > 320) {
      return json(400, { error: "اختر فرعًا صحيحًا واكتب بريدًا إلكترونيًا صحيحًا." }, origin);
    }
    if (requestedRole !== "manager" && requestedRole !== "staff") {
      return json(400, { error: "دور الموظف يجب أن يكون مسؤول فرع أو موظفًا." }, origin);
    }
    if (email === caller.email.toLowerCase()) return json(400, { error: "لا يمكن دعوة حسابك الشخصي كموظف فرع." }, origin);

    const appUrl = approvedAppUrl();
    const { data: branch, error: branchError } = await adminClient
      .from("branches").select("id,business_id,is_active").eq("id", branchId).maybeSingle();
    if (branchError) return json(500, { error: "تعذر التحقق من الفرع." }, origin);
    if (!branch || !branch.is_active) return json(404, { error: "الفرع غير موجود أو غير نشط." }, origin);

    const [platformResult, businessResult, managerResult] = await Promise.all([
      adminClient.from("platform_admins").select("user_id").eq("user_id", caller.id).maybeSingle(),
      adminClient.from("business_members").select("role,is_active")
        .eq("business_id", branch.business_id).eq("user_id", caller.id).eq("is_active", true).maybeSingle(),
      adminClient.from("branch_members").select("role,is_active")
        .eq("business_id", branch.business_id).eq("branch_id", branchId)
        .eq("user_id", caller.id).eq("is_active", true).maybeSingle(),
    ]);
    if (platformResult.error || businessResult.error || managerResult.error) {
      return json(500, { error: "تعذر التحقق من صلاحياتك." }, origin);
    }
    const isPlatformAdmin = Boolean(platformResult.data);
    const businessRole = businessResult.data?.role ?? "";
    const isBusinessAdmin = ["owner", "admin"].includes(businessRole);
    const isBranchManager = managerResult.data?.role === "manager";
    if (!isPlatformAdmin && !isBusinessAdmin && !isBranchManager) {
      return json(403, { error: "ليس لديك صلاحية دعوة موظفين لهذا الفرع." }, origin);
    }
    if (isBranchManager && !isPlatformAdmin && !isBusinessAdmin && requestedRole !== "staff") {
      return json(403, { error: "مسؤول الفرع يستطيع دعوة موظف فقط." }, origin);
    }

    const consumeLimit = async (scope: string, subject: string, limit: number) => {
      const { data, error } = await adminClient.rpc("wafy_consume_invitation_rate_limit", {
        p_scope: scope, p_subject: subject, p_limit: limit, p_window_seconds: 3600,
      });
      if (error) throw new Error("خدمة الحد من الدعوات غير متاحة؛ لم يتم إصدار الدعوة.");
      return data === true;
    };
    if (!await consumeLimit("branch_inviter", caller.id, 10)) {
      return json(429, { error: "وصلت إلى الحد المسموح للدعوات في الساعة. حاول لاحقًا." }, origin);
    }
    if (!await consumeLimit("branch_target", email, 3)) {
      return json(429, { error: "تم إرسال عدد كبير من الدعوات لهذا البريد. حاول لاحقًا." }, origin);
    }

    // Search the complete Auth directory or fail closed; a partial lookup must
    // never be interpreted as proof that an account does not exist.
    let targetUser: { id: string; email: string; emailConfirmed: boolean; metadata: Record<string, unknown> } | null = null;
    let lookupComplete = false;
    for (let page = 1; page <= 20; page++) {
      const { data, error } = await adminClient.auth.admin.listUsers({ page, perPage: 1000 });
      if (error) return json(503, { error: "تعذر التحقق من الحساب المدعو بأمان. حاول لاحقًا." }, origin);
      const found = data.users.find((u) => (u.email ?? "").toLowerCase() === email);
      if (found) {
        targetUser = {
          id: found.id,
          email: found.email ?? email,
          emailConfirmed: Boolean(found.email_confirmed_at),
          metadata: found.user_metadata ?? {},
        };
        break;
      }
      if (data.users.length < 1000) { lookupComplete = true; break; }
    }
    if (!targetUser && !lookupComplete) return json(503, { error: "تعذر إكمال البحث عن الحساب بأمان. حاول لاحقًا." }, origin);

    const existingBranchMembership = targetUser
      ? await adminClient.from("branch_members").select("role,is_active")
        .eq("business_id", branch.business_id).eq("branch_id", branchId)
        .eq("user_id", targetUser.id).maybeSingle()
      : { data: null, error: null };
    if (existingBranchMembership.error) return json(500, { error: "تعذر التحقق من عضوية الفرع الحالية." }, origin);
    if (existingBranchMembership.data?.is_active) {
      return json(409, { error: "هذا الحساب عضو نشط بالفعل في الفرع." }, origin);
    }
    if (isBranchManager && !isPlatformAdmin && !isBusinessAdmin &&
        existingBranchMembership.data?.role === "manager") {
      return json(403, { error: "مسؤول الفرع لا يستطيع تعديل صلاحيات مسؤول فرع آخر." }, origin);
    }

    if (targetUser && !targetUser.emailConfirmed && targetUser.metadata.wafy_invitation !== "branch_staff") {
      return json(409, {
        error: "هذا البريد مرتبط بحساب غير مؤكد من دعوة أخرى. لا يمكن إعادة استخدامه تلقائيًا.",
      }, origin);
    }
    if (targetUser) {
      const [businessMembership, branchMembership] = await Promise.all([
        adminClient.from("business_members").select("id").eq("business_id", branch.business_id).eq("user_id", targetUser.id).maybeSingle(),
        adminClient.from("branch_members").select("id").eq("business_id", branch.business_id).eq("user_id", targetUser.id).limit(1),
      ]);
      if (businessMembership.error || branchMembership.error) return json(500, { error: "تعذر التحقق من صلاحيات الحساب الحالي." }, origin);
      if (businessMembership.data) return json(409, { error: "هذا الحساب لديه صلاحية عامة في النشاط ولا يمكن إضافته كموظف فرع." }, origin);
    }

    const invitationId = crypto.randomUUID();
    const token = randomToken();
    const tokenHash = await sha256Hex(token);
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
    const { data: issuedId, error: issueError } = await adminClient.rpc("wafy_issue_pending_invitation", {
      p_invitation_id: invitationId, p_invitation_type: "branch_staff", p_email: email,
      p_token_hash: tokenHash, p_invited_by: caller.id, p_business_id: branch.business_id,
      p_branch_id: branchId, p_role: requestedRole,
      p_requires_password_setup: !targetUser?.emailConfirmed, p_business_payload: null,
      p_expires_at: expiresAt,
    });
    if (issueError || issuedId !== invitationId) {
      return json(409, { error: "تعذر إصدار الدعوة بأمان. لم يتم إلغاء الدعوة السابقة.", invitation_sent: false }, origin);
    }

    const inviteUrl = new URL(appUrl);
    inviteUrl.searchParams.set("wafy_invitation_id", invitationId);
    inviteUrl.searchParams.set("wafy_invitation_token", token);
    inviteUrl.searchParams.set("wafy_invitation_kind", "branch_staff");

    if (targetUser?.emailConfirmed) {
      const { data: activated, error: activationError } = await adminClient.rpc("wafy_activate_pending_invitation", {
        p_invitation_id: invitationId, p_actor_id: caller.id,
      });
      if (activationError || activated !== true) {
        await adminClient.from("wafy_pending_invitations").update({ revoked_at: new Date().toISOString() }).eq("id", invitationId)
        .is("accepted_at", null).is("delivery_confirmed_at", null);
        return json(503, { error: "تعذر تفعيل رابط الدعوة. لم تتغير العضوية؛ أعد إصدار الدعوة بعد مراجعة الصلاحيات." }, origin);
      }
      inviteUrl.search = "";
      inviteUrl.hash = new URLSearchParams({
        wafy_invitation_id: invitationId,
        wafy_invitation_token: token,
        wafy_invitation_kind: "branch_staff",
      }).toString();
      return json(200, {
        success: true, invitation_sent: false, share_required: true,
        share_url: inviteUrl.toString(), expires_at: expiresAt,
        message: "انسخ الرابط وأرسله إلى البريد المدعو. لن تضاف العضوية إلا بعد تسجيل الدخول بهذا البريد وقبول الدعوة.",
      }, origin);
    }

    const { data: invited, error: inviteError } = await adminClient.auth.admin.inviteUserByEmail(email, {
      data: { wafy_invitation: "branch_staff" },
      redirectTo: inviteUrl.toString(),
    });
    if (inviteError || !invited.user || (invited.user.email ?? "").toLowerCase() !== email || (targetUser && invited.user.id !== targetUser.id)) {
      await adminClient.from("wafy_pending_invitations")
        .update({ revoked_at: new Date().toISOString() }).eq("id", invitationId)
        .is("accepted_at", null).is("delivery_confirmed_at", null);
      return json(409, {
        error: "تعذر إرسال رسالة تفعيل الحساب من Supabase Auth. لم تُمنح أي عضوية، وأُلغي رابط الدعوة.",
        invitation_sent: false, membership_changed: false,
      }, origin);
    }
    const { data: activated, error: activationError } = await adminClient.rpc("wafy_activate_pending_invitation", {
      p_invitation_id: invitationId, p_actor_id: caller.id,
    });
    if (activationError || activated !== true) {
      await adminClient.from("wafy_pending_invitations").update({ revoked_at: new Date().toISOString() }).eq("id", invitationId)
        .is("accepted_at", null).is("delivery_confirmed_at", null);
      return json(503, { error: "وصلت رسالة الدعوة لكن تعذر تفعيل الرابط بأمان. أعد إصدار الدعوة بعد مراجعة الصلاحيات.", invitation_sent: true }, origin);
    }
    return json(200, {
      success: true, invitation_sent: true, share_required: false,
      expires_at: expiresAt,
      message: "تم إرسال رسالة التحقق. ستتم إضافة الموظف بعد فتح الرسالة وإكمال قبول الدعوة.",
    }, origin);
  } catch (error) {
    return json(400, { error: error instanceof Error ? error.message : "تعذر إصدار الدعوة." }, origin);
  }
});
