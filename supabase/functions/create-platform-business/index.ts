// WAFY platform-admin business creation and owner invitation.
// Temporarily fail closed until owner invitations have server-side single-use acceptance.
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

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin");
  if (origin && !ALLOWED_ORIGINS.has(origin)) return json(403, { error: "Origin not allowed" }, origin);
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders(origin) });
  if (req.method !== "POST") return json(405, { error: "Method not allowed" }, origin);

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  if (!supabaseUrl || !anonKey) return json(500, { error: "Server configuration is incomplete" }, origin);

  const authorization = req.headers.get("authorization");
  if (!authorization?.startsWith("Bearer ")) return json(401, { error: "Authentication required" }, origin);

  const callerClient = createClient(supabaseUrl, anonKey, {
    global: { headers: { Authorization: authorization } },
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const { data: callerData, error: callerError } = await callerClient.auth.getUser();
  if (callerError || !callerData.user) return json(401, { error: "Invalid or expired session" }, origin);

  // Verify the caller's platform role, but do not create an Auth user,
  // business, or owner membership until a verified invitation is accepted.
  const { data: isPlatformAdmin, error: adminCheckError } = await callerClient.rpc("is_platform_admin");
  if (adminCheckError || isPlatformAdmin !== true) {
    return json(403, { error: "هذه العملية متاحة لصاحب المنصة فقط" }, origin);
  }

  return json(503, {
    error: "دعوات أصحاب الأنشطة متوقفة مؤقتًا حتى اكتمال قبول الدعوة الآمن. لم يتم إنشاء نشاط أو عضوية.",
    invitation_sent: false,
    business_created: false,
    membership_changed: false,
  }, origin);
});
