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

    // Fail closed until owner invitations use a server-verified, single-use
    // acceptance record. The current flow creates business ownership before
    // the invited person proves control of the email/account.
    return json(503, {
      error: "دعوات أصحاب الأنشطة متوقفة مؤقتًا حتى اكتمال قبول الدعوة الآمن. لم يتم إنشاء نشاط أو عضوية.",
      invitation_sent: false,
      business_created: false,
      membership_changed: false,
    }, origin);

  } catch (_error) {
    return json(400, { error: "تعذر معالجة طلب إنشاء النشاط." }, origin);
  }
});
