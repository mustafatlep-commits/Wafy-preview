// Accept a WAFY invitation using the authenticated, email-verified account.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.49.1";

const ALLOWED_ORIGINS = new Set(["https://mustafatlep-commits.github.io"]);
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

const sha256Hex = async (value: string): Promise<string> => {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
};

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin");
  if (origin && !ALLOWED_ORIGINS.has(origin)) {
    return json(403, { error: "Origin not allowed" }, origin);
  }
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders(origin) });
  if (req.method !== "POST") return json(405, { error: "Method not allowed" }, origin);

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!supabaseUrl || !anonKey || !serviceRoleKey) {
    return json(500, { error: "Server configuration is incomplete" }, origin);
  }

  const authorization = req.headers.get("authorization");
  if (!authorization?.startsWith("Bearer ")) {
    return json(401, { error: "يجب تسجيل الدخول بالحساب المدعو أولاً." }, origin);
  }

  const callerClient = createClient(supabaseUrl, anonKey, {
    global: { headers: { Authorization: authorization } },
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const { data: authData, error: authError } = await callerClient.auth.getUser();
  const user = authData.user;
  if (authError || !user || !user.email) {
    return json(401, { error: "جلسة الدخول غير صالحة. سجّل الدخول بالحساب المدعو." }, origin);
  }
  if (!user.email_confirmed_at) {
    return json(403, { error: "يجب تأكيد البريد الإلكتروني قبل قبول الدعوة." }, origin);
  }

  let payload: { invitation_id?: unknown; token?: unknown };
  try {
    payload = await req.json();
  } catch {
    return json(400, { error: "بيانات الدعوة غير صالحة." }, origin);
  }
  const invitationId = typeof payload?.invitation_id === "string" ? payload.invitation_id.trim() : "";
  const token = typeof payload?.token === "string" ? payload.token.trim() : "";
  const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  if (!uuidPattern.test(invitationId) || token.length < 32 || token.length > 128 || !/^[A-Za-z0-9_-]+$/.test(token)) {
    return json(400, { error: "رابط الدعوة أو رمزه غير صالح." }, origin);
  }

  try {
    const adminClient = createClient(supabaseUrl, serviceRoleKey, {
      auth: { persistSession: false, autoRefreshToken: false },
    });
    const { data, error } = await adminClient.rpc("wafy_accept_pending_invitation", {
      p_invitation_id: invitationId,
      p_token_hash: await sha256Hex(token),
      p_user_id: user.id,
      p_verified_email: user.email.toLowerCase(),
    });
    if (error) {
      const safeMessages = [
        "الدعوة غير موجودة أو أن رمزها غير صحيح",
        "هذا الرابط مخصص لبريد إلكتروني آخر",
        "تم استخدام هذه الدعوة من قبل",
        "تم إلغاء هذه الدعوة",
        "انتهت صلاحية هذه الدعوة",
        "يجب تأكيد البريد الإلكتروني المطابق للدعوة أولاً",
        "لم تعد لدى مرسل الدعوة صلاحية إضافة هذا الموظف",
        "لم تعد لدى مرسل الدعوة صلاحية إنشاء نشاط جديد",
        "الفرع غير موجود أو غير نشط",
        "هذا الحساب لديه عضوية عامة في النشاط ولا يمكن إضافته كموظف فرع",
        "هذا الحساب لديه عضوية نشطة بالفعل في الفرع",
        "مسؤول الفرع لا يستطيع دعوة مسؤول فرع آخر",
        "مسؤول الفرع لا يستطيع تغيير دور مسؤول فرع سابق",
        "بيانات النشاط المحفوظة في الدعوة غير صالحة",
      ];
      const safeMessage = safeMessages.find((message) => error.message?.includes(message))
        ?? "تعذر قبول الدعوة. تحقق من البريد الإلكتروني وصلاحية الرابط، ثم حاول مرة أخرى.";
      return json(409, { error: safeMessage }, origin);
    }
    if (!data?.success) {
      return json(409, { error: "لم يؤكد الخادم قبول الدعوة." }, origin);
    }
    if (data.requires_password_setup === true) {
      const { error: metadataError } = await adminClient.auth.admin.updateUserById(user.id, {
        user_metadata: { ...(user.user_metadata ?? {}), wafy_password_setup_pending: true },
      });
      if (metadataError) {
        return json(503, { error: "تم قبول الدعوة، لكن تعذر حفظ حالة إعداد كلمة المرور. أعد فتح رابط الدعوة للمحاولة مرة أخرى." }, origin);
      }
    }
    return json(200, data, origin);
  } catch {
    return json(500, { error: "تعذر إكمال قبول الدعوة. لم يتم تأكيد منح الصلاحية." }, origin);
  }
});
