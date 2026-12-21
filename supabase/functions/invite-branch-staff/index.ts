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

    // Fail closed until a server-verified, single-use invitation acceptance
    // flow exists. Do not create Auth users, send invites, or grant membership
    // before the recipient proves possession of an invitation bound to their
    // authenticated identity and the exact branch.
    return json(503, {
      error: "دعوات الفروع متوقفة مؤقتًا لحماية الحسابات. لن تُمنح أي عضوية قبل تفعيل قبول الدعوة الآمن.",
      invitation_sent: false,
      membership_changed: false,
    }, origin);

  } catch (_error) {
    return json(400, { error: "Invalid request or invitation could not be processed" }, origin);
  }
});
