// WAFY platform-admin business creation and owner invitation.
// The service-role key is used only in this server-side Edge Function.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.49.1";

const ALLOWED_ORIGINS = new Set(["https://mustafatlep-commits.github.io"]);
const APP_URL = "https://mustafatlep-commits.github.io/Wafy-preview/";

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
  if (origin && !ALLOWED_ORIGINS.has(origin)) return json(403, { error: "Origin not allowed" }, origin);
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
    const { data: callerData, error: callerError } = await callerClient.auth.getUser();
    if (callerError || !callerData.user) return json(401, { error: "Invalid or expired session" }, origin);

    // Authorize platform-admin access before using the service-role client for any
    // Auth directory lookup or account creation. The database RPC re-checks this
    // permission later, but that check alone would be too late to protect Auth admin APIs.
    const { data: isPlatformAdmin, error: adminCheckError } = await callerClient.rpc("is_platform_admin");
    if (adminCheckError || isPlatformAdmin !== true) {
      return json(403, { error: "هذه العملية متاحة لصاحب المنصة فقط" }, origin);
    }


    const payload = await req.json();
    const name = typeof payload?.name === "string" ? payload.name.trim() : "";
    const category = typeof payload?.category === "string" ? payload.category.trim() : "";
    const phone = typeof payload?.phone === "string" ? payload.phone.trim() : "";
    const businessEmail = typeof payload?.email === "string" ? payload.email.trim().toLowerCase() : "";
    const ownerEmail = typeof payload?.owner_email === "string" ? payload.owner_email.trim().toLowerCase() : "";
    const address = typeof payload?.address === "string" ? payload.address.trim() : "";
    const requestId = typeof payload?.request_id === "string" ? payload.request_id : "";
    const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
    const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

    if (!uuidPattern.test(requestId) || !name || name.length > 120 || category.length > 80 || address.length > 300 ||
      (phone && !/^\d{11}$/.test(phone)) || (businessEmail && (!emailPattern.test(businessEmail) || businessEmail.length > 320)) || !emailPattern.test(ownerEmail) || ownerEmail.length > 320) {
      return json(400, { error: "راجع اسم النشاط وبياناته والبريد الإلكتروني ورقم الهاتف." }, origin);
    }


    // Resolve the owner account. Fail closed if the Auth directory cannot be
    // completely searched; never create a second account based on a partial scan.
    let targetUser: { id: string; confirmed: boolean; userMetadata?: Record<string, unknown> } | null = null;
    let lookupComplete = false;
    for (let page = 1; page <= 20; page++) {
      const { data, error } = await adminClient.auth.admin.listUsers({ page, perPage: 1000 });
      if (error) return json(500, { error: "تعذر التحقق من حساب البريد الإلكتروني." }, origin);
      const found = data.users.find((user) => (user.email ?? "").toLowerCase() === ownerEmail);
      if (found) {
        targetUser = {
          id: found.id,
          confirmed: Boolean(found.confirmed_at || found.email_confirmed_at || found.phone_confirmed_at),
          userMetadata: found.user_metadata ?? {},
        };
        break;
      }
      if (data.users.length < 1000) {
        lookupComplete = true;
        break;
      }
    }
    if (!targetUser && !lookupComplete) {
      return json(503, { error: "تعذر إكمال البحث الآمن عن الحساب. حاول مرة أخرى لاحقًا." }, origin);
    }

    let invitationSent = false;
    let needsInvitation = !targetUser?.confirmed;

    // Never delete a pending Auth account to recover an invitation. Only
    // resend for an account created by the WAFY owner-invitation flow, and
    // fail closed if it already has WAFY references that require reconciliation.
    let resendExistingPendingInvite = false;
    if (targetUser && !targetUser.confirmed) {
      if (targetUser.userMetadata?.wafy_invitation !== "business_owner") {
        return json(409, {
          error: "البريد مرتبط بحساب غير مؤكد موجود بالفعل. لا يمكن استخدامه كحساب صاحب نشاط قبل معالجة دعوته السابقة.",
          invitation_sent: false,
        }, origin);
      }
      // An owner may manage multiple businesses. Request-level idempotency
      // below prevents a retry from creating another business.
      const [branchMemberships, platformAdmin] = await Promise.all([
        adminClient.from("branch_members").select("id").eq("user_id", targetUser.id).limit(1),
        adminClient.from("platform_admins").select("user_id").eq("user_id", targetUser.id).limit(1),
      ]);
      if (branchMemberships.error || platformAdmin.error) {
        return json(500, { error: "تعذر التحقق بأمان من ارتباطات حساب صاحب النشاط." }, origin);
      }
      if (branchMemberships.data?.length || platformAdmin.data?.length) {
        return json(409, {
          error: "هذا الحساب المعلق مرتبط بالفعل بدور آخر في WAFY. لن نغيّر صلاحياته تلقائيًا.",
          invitation_sent: false,
        }, origin);
      }
      resendExistingPendingInvite = true;
    }

    const ownerInviteUrl = new URL(APP_URL);
    ownerInviteUrl.searchParams.set("wafy_flow", "business_owner_invite");
    if (!targetUser) {
      // Apply invitation limits only when an email will actually be sent.
      if (!await consumeInviteLimit("business_owner_inviter", callerData.user.id, 3)) {
        return json(429, { error: "تم تجاوز حد دعوات أصحاب الأنشطة. حاول لاحقًا." }, origin);
      }
      if (!await consumeInviteLimit("business_owner_target", ownerEmail, 3)) {
        return json(429, { error: "تم إرسال عدد كبير من الدعوات لهذا البريد. حاول لاحقًا." }, origin);
      }
      const { data: invited, error: inviteError } = await adminClient.auth.admin.inviteUserByEmail(ownerEmail, {
        data: { wafy_invitation: "business_owner" },
        redirectTo: ownerInviteUrl.toString(),
      });
      if (inviteError || !invited.user || (targetUser && invited.user.id !== targetUser.id)) {
        return json(409, {
          error: "تعذر إرسال دعوة صاحب النشاط عبر Supabase Auth. لم يتم إنشاء النشاط أو تعديل عضويته.",
          invitation_sent: false,
        }, origin);
      }
      if (!targetUser) targetUser = { id: invited.user.id, confirmed: false };
      invitationSent = true;
      needsInvitation = true;
    }

    // The database function re-checks auth.uid() as a platform admin and
    // atomically creates the business plus its owner membership.
    const { data: created, error: createError } = await callerClient.rpc(
      "wafy_platform_create_business",
      {
        p_name: name,
        p_category: category || null,
        p_phone: phone || null,
        p_email: businessEmail || null,
        p_address: address || null,
        p_owner_user_id: targetUser.id,
        p_request_id: requestId,
      },
    );
    if (createError || !created?.success || !created?.business_id) {
      const failureMessage = createError?.message || "لم يؤكد الخادم إنشاء النشاط وربط صاحبه.";
      if (invitationSent) {
        return json(200, {
          success: false,
          business_created: false,
          invitation_sent: true,
          warning: "تم قبول إرسال دعوة المالك عبر Supabase، لكن لم يكتمل إنشاء النشاط وربط صاحبه. احتفظ بالبريد وأعد المحاولة بعد معالجة الخطأ؛ لم نحذف حسابه.",
          error: failureMessage,
        }, origin);
      }
      return json(409, {
        error: failureMessage,
        invitation_sent: false,
      }, origin);
    }

    // For an existing pending WAFY owner, commit or recover the business
    // first, then resend the invitation. A mail-provider/Auth error can no
    // longer hide a successfully created business from the retry path.
    if (resendExistingPendingInvite) {
      // The business may already be committed. If the retry limit is reached,
      // report that durable success and keep the same request ID for recovery.
      let resendAllowed = false;
      try {
        const inviterAllowed = await consumeInviteLimit("business_owner_inviter", callerData.user.id, 3);
        const targetAllowed = inviterAllowed
          ? await consumeInviteLimit("business_owner_target", ownerEmail, 3)
          : false;
        resendAllowed = inviterAllowed && targetAllowed;
      } catch (_rateLimitError) {
        resendAllowed = false;
      }
      if (!resendAllowed) {
        return json(200, {
          success: true,
          business_created: true,
          business_id: created.business_id,
          invitation_sent: false,
          invitation_pending: true,
          replayed: created.replayed === true,
          warning: "تم إنشاء النشاط وربط صاحبه بالفعل، لكن تعذر إرسال الدعوة الآن بسبب حد المحاولات أو تعذر خدمة الحماية. أعد المحاولة لاحقًا بنفس البيانات؛ لن يُنشأ نشاط مكرر.",
        }, origin);
      }
      const { data: invited, error: inviteError } = await adminClient.auth.admin.inviteUserByEmail(ownerEmail, {
        data: { wafy_invitation: "business_owner" },
        redirectTo: ownerInviteUrl.toString(),
      });
      if (inviteError || !invited.user || invited.user.id !== targetUser.id) {
        return json(200, {
          success: true,
          business_created: true,
          business_id: created.business_id,
          invitation_sent: false,
          invitation_pending: true,
          replayed: created.replayed === true,
          warning: "تم إنشاء النشاط وربط صاحبه بالفعل، لكن تعذرت إعادة إرسال الدعوة. أعد المحاولة بنفس البيانات بعد مراجعة إعدادات البريد؛ لن يتم إنشاء نشاط آخر.",
        }, origin);
      }
      invitationSent = true;
    }

    return json(200, {
      success: true,
      business_id: created.business_id,
      invitation_sent: invitationSent,
      invitation_pending: needsInvitation && !invitationSent,
      owner_account_exists: !needsInvitation,
      replayed: created.replayed === true,
    }, origin);
  } catch (_error) {
    return json(400, { error: "تعذر معالجة طلب إنشاء النشاط." }, origin);
  }
});
