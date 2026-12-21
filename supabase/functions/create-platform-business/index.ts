// Issue a business-owner invitation. The business is created only on verified acceptance.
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
    if (callerError || !callerData.user) return json(401, { error: "Invalid or expired session" }, origin);
    const { data: isPlatformAdmin, error: adminCheckError } = await callerClient.rpc("is_platform_admin");
    if (adminCheckError || isPlatformAdmin !== true) {
      return json(403, { error: "هذه العملية متاحة لصاحب المنصة فقط." }, origin);
    }

    let payload: {
      name?: unknown; category?: unknown; phone?: unknown; email?: unknown;
      address?: unknown; owner_email?: unknown;
    };
    try { payload = await req.json(); } catch { return json(400, { error: "Invalid request body" }, origin); }
    const name = typeof payload.name === "string" ? payload.name.trim() : "";
    const category = typeof payload.category === "string" ? payload.category.trim() : "";
    const phone = typeof payload.phone === "string" ? payload.phone.trim() : "";
    const businessEmail = typeof payload.email === "string" ? payload.email.trim().toLowerCase() : "";
    const address = typeof payload.address === "string" ? payload.address.trim() : "";
    const ownerEmail = typeof payload.owner_email === "string" ? payload.owner_email.trim().toLowerCase() : "";
    const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!name || name.length > 120 || category.length > 80 || address.length > 300 ||
        (phone && !/^\d{11}$/.test(phone)) ||
        (businessEmail && (!emailPattern.test(businessEmail) || businessEmail.length > 320)) ||
        !emailPattern.test(ownerEmail) || ownerEmail.length > 320) {
      return json(400, { error: "راجع اسم النشاط وبياناته والبريد الإلكتروني ورقم الهاتف." }, origin);
    }

    const appUrl = approvedAppUrl();
    const consumeLimit = async (scope: string, subject: string, limit: number) => {
      const { data, error } = await adminClient.rpc("wafy_consume_invitation_rate_limit", {
        p_scope: scope, p_subject: subject, p_limit: limit, p_window_seconds: 3600,
      });
      if (error) throw new Error("خدمة الحد من الدعوات غير متاحة؛ لم يتم إصدار الدعوة.");
      return data === true;
    };
    if (!await consumeLimit("business_owner_inviter", callerData.user.id, 3)) {
      return json(429, { error: "تم تجاوز حد دعوات أصحاب الأنشطة في الساعة. حاول لاحقًا." }, origin);
    }
    if (!await consumeLimit("business_owner_target", ownerEmail, 3)) {
      return json(429, { error: "تم إرسال عدد كبير من الدعوات لهذا البريد. حاول لاحقًا." }, origin);
    }

    let targetUser: { id: string; emailConfirmed: boolean; metadata: Record<string, unknown> } | null = null;
    let lookupComplete = false;
    for (let page = 1; page <= 20; page++) {
      const { data, error } = await adminClient.auth.admin.listUsers({ page, perPage: 1000 });
      if (error) return json(503, { error: "تعذر التحقق من حساب المالك بأمان. حاول لاحقًا." }, origin);
      const found = data.users.find((u) => (u.email ?? "").toLowerCase() === ownerEmail);
      if (found) {
        targetUser = {
          id: found.id,
          emailConfirmed: Boolean(found.email_confirmed_at),
          metadata: found.user_metadata ?? {},
        };
        break;
      }
      if (data.users.length < 1000) { lookupComplete = true; break; }
    }
    if (!targetUser && !lookupComplete) return json(503, { error: "تعذر إكمال البحث عن الحساب بأمان. حاول لاحقًا." }, origin);

    if (targetUser && !targetUser.emailConfirmed) {
      if (targetUser.metadata.wafy_invitation !== "business_owner") {
        return json(409, {
          error: "هذا البريد مرتبط بحساب غير مؤكد من دعوة أخرى. لا يمكن إعادة استخدامه تلقائيًا.",
        }, origin);
      }
      const [businessMemberships, branchMemberships, platformAdmin] = await Promise.all([
        adminClient.from("business_members").select("id").eq("user_id", targetUser.id).limit(1),
        adminClient.from("branch_members").select("id").eq("user_id", targetUser.id).limit(1),
        adminClient.from("platform_admins").select("user_id").eq("user_id", targetUser.id).maybeSingle(),
      ]);
      if (businessMemberships.error || branchMemberships.error || platformAdmin.error) {
        return json(500, { error: "تعذر التحقق من ارتباطات حساب المالك بأمان." }, origin);
      }
      if (businessMemberships.data?.length || branchMemberships.data?.length || platformAdmin.data) {
        return json(409, { error: "الحساب المعلق مرتبط بالفعل بصلاحيات في WAFY؛ لن ننشئ نشاطًا مكررًا." }, origin);
      }
    }

    const invitationId = crypto.randomUUID();
    const token = randomToken();
    const tokenHash = await sha256Hex(token);
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
    const businessPayload = {
      name, category: category || null, phone: phone || null,
      email: businessEmail || null, address: address || null,
    };
    const { data: issuedId, error: issueError } = await adminClient.rpc("wafy_issue_pending_invitation", {
      p_invitation_id: invitationId, p_invitation_type: "business_owner", p_email: ownerEmail,
      p_token_hash: tokenHash, p_invited_by: callerData.user.id, p_business_id: null,
      p_branch_id: null, p_role: null, p_requires_password_setup: !targetUser?.emailConfirmed,
      p_business_payload: businessPayload, p_expires_at: expiresAt,
    });
    if (issueError || issuedId !== invitationId) {
      return json(409, { error: "تعذر إصدار دعوة المالك بأمان. لم يتم إلغاء الدعوة السابقة.", invitation_sent: false }, origin);
    }

    const inviteUrl = new URL(appUrl);
    inviteUrl.searchParams.set("wafy_invitation_id", invitationId);
    inviteUrl.searchParams.set("wafy_invitation_token", token);
    inviteUrl.searchParams.set("wafy_invitation_kind", "business_owner");
    if (targetUser?.emailConfirmed) {
      const { data: activated, error: activationError } = await adminClient.rpc("wafy_activate_pending_invitation", {
        p_invitation_id: invitationId, p_actor_id: callerData.user.id,
      });
      if (activationError || activated !== true) {
        await adminClient.from("wafy_pending_invitations").update({ revoked_at: new Date().toISOString() }).eq("id", invitationId)
        .is("accepted_at", null).is("delivery_confirmed_at", null);
        return json(503, { error: "تعذر تفعيل رابط دعوة المالك. لم يتم إنشاء النشاط؛ أعد المحاولة بعد مراجعة الصلاحيات." }, origin);
      }
      inviteUrl.search = "";
      inviteUrl.hash = new URLSearchParams({
        wafy_invitation_id: invitationId,
        wafy_invitation_token: token,
        wafy_invitation_kind: "business_owner",
      }).toString();
      return json(200, {
        success: true, business_created: false, invitation_sent: false, share_required: true,
        share_url: inviteUrl.toString(), expires_at: expiresAt,
        message: "انسخ الرابط وأرسله إلى البريد المدعو. لن يتم إنشاء النشاط أو منحه صلاحية المالك إلا بعد قبول الدعوة.",
      }, origin);
    }

    const { data: invited, error: inviteError } = await adminClient.auth.admin.inviteUserByEmail(ownerEmail, {
      data: { wafy_invitation: "business_owner" },
      redirectTo: inviteUrl.toString(),
    });
    if (inviteError || !invited.user || (invited.user.email ?? "").toLowerCase() !== ownerEmail || (targetUser && invited.user.id !== targetUser.id)) {
      await adminClient.from("wafy_pending_invitations")
        .update({ revoked_at: new Date().toISOString() }).eq("id", invitationId)
        .is("accepted_at", null).is("delivery_confirmed_at", null);
      return json(409, {
        error: "تعذر إرسال رسالة دعوة المالك من Supabase Auth. لم يتم إنشاء النشاط أو العضوية، وأُلغي الرابط.",
        invitation_sent: false, business_created: false, membership_changed: false,
      }, origin);
    }
    const { data: activated, error: activationError } = await adminClient.rpc("wafy_activate_pending_invitation", {
      p_invitation_id: invitationId, p_actor_id: callerData.user.id,
    });
    if (activationError || activated !== true) {
      await adminClient.from("wafy_pending_invitations").update({ revoked_at: new Date().toISOString() }).eq("id", invitationId)
        .is("accepted_at", null).is("delivery_confirmed_at", null);
      return json(503, { error: "وصلت رسالة دعوة المالك لكن تعذر تفعيل الرابط بأمان. أعد إصدار الدعوة بعد مراجعة الصلاحيات.", invitation_sent: true, business_created: false }, origin);
    }
    return json(200, {
      success: true, business_created: false, invitation_sent: true, share_required: false,
      expires_at: expiresAt,
      message: "تم إرسال رسالة التحقق. لن يتم إنشاء النشاط وربط المالك إلا بعد قبول الدعوة.",
    }, origin);
  } catch (error) {
    return json(400, { error: error instanceof Error ? error.message : "تعذر إصدار الدعوة." }, origin);
  }
});
