// List and revoke pending WAFY invitations with server-side scope checks.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.49.1";

const ALLOWED_ORIGIN = "https://mustafatlep-commits.github.io";
const cors = (origin: string | null) => ({
  "Access-Control-Allow-Origin": origin === ALLOWED_ORIGIN ? origin : ALLOWED_ORIGIN,
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
});
const json = (status: number, body: Record<string, unknown>, origin: string | null) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors(origin), "Content-Type": "application/json" } });

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("origin");
  if (origin && origin !== ALLOWED_ORIGIN) return json(403, { error: "Origin not allowed" }, origin);
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors(origin) });
  if (req.method !== "POST") return json(405, { error: "Method not allowed" }, origin);

  const url = Deno.env.get("SUPABASE_URL");
  const anon = Deno.env.get("SUPABASE_ANON_KEY");
  const service = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!url || !anon || !service) return json(500, { error: "Server configuration is incomplete" }, origin);
  const authorization = req.headers.get("authorization");
  if (!authorization?.startsWith("Bearer ")) return json(401, { error: "Authentication required" }, origin);

  const callerClient = createClient(url, anon, { global: { headers: { Authorization: authorization } }, auth: { persistSession: false, autoRefreshToken: false } });
  const admin = createClient(url, service, { auth: { persistSession: false, autoRefreshToken: false } });
  try {
    const { data: authData, error: authError } = await callerClient.auth.getUser();
    const caller = authData.user;
    if (authError || !caller) return json(401, { error: "Invalid or expired session" }, origin);
    let body: { action?: unknown; branch_id?: unknown; invitation_id?: unknown };
    try { body = await req.json(); } catch { return json(400, { error: "Invalid request body" }, origin); }
    const action = body.action;
    const isPlatform = async () => {
      const { data, error } = await admin.from("platform_admins").select("user_id").eq("user_id", caller.id).maybeSingle();
      if (error) throw new Error("تعذر التحقق من صلاحية صاحب المنصة.");
      return Boolean(data);
    };
    const platform = await isPlatform();

    if (action === "list_owner") {
      if (!platform) return json(403, { error: "هذه القائمة متاحة لصاحب المنصة فقط." }, origin);
      const { data, error } = await admin.from("wafy_pending_invitations")
        .select("id,email,created_at,expires_at,invited_by")
        .eq("invitation_type", "business_owner").not("delivery_confirmed_at", "is", null).is("accepted_at", null).is("revoked_at", null)
        .gt("expires_at", new Date().toISOString()).order("created_at", { ascending: false }).limit(100);
      if (error) return json(503, { error: "تعذر تحميل دعوات أصحاب الأنشطة." }, origin);
      return json(200, { success: true, invitations: data ?? [] }, origin);
    }

    if (action === "list_branch") {
      const branchId = typeof body.branch_id === "string" ? body.branch_id : "";
      if (!/^[0-9a-f-]{36}$/i.test(branchId)) return json(400, { error: "فرع غير صالح." }, origin);
      const { data: branch, error: branchError } = await admin.from("branches").select("id,business_id,is_active").eq("id", branchId).maybeSingle();
      if (branchError || !branch) return json(404, { error: "الفرع غير موجود." }, origin);
      if (!branch.is_active) return json(404, { error: "الفرع متوقف ولا يمكن عرض دعواته." }, origin);
      const [bm, manager] = await Promise.all([
        admin.from("business_members").select("role").eq("business_id", branch.business_id).eq("user_id", caller.id).eq("is_active", true).maybeSingle(),
        admin.from("branch_members").select("role").eq("business_id", branch.business_id).eq("branch_id", branchId).eq("user_id", caller.id).eq("is_active", true).maybeSingle(),
      ]);
      if (bm.error || manager.error) return json(503, { error: "تعذر التحقق من صلاحيات الفرع." }, origin);
      const businessAdmin = ["owner", "admin"].includes(bm.data?.role ?? "");
      const branchManager = manager.data?.role === "manager";
      if (!platform && !businessAdmin && !branchManager) return json(403, { error: "ليس لديك صلاحية عرض دعوات هذا الفرع." }, origin);
      let query = admin.from("wafy_pending_invitations")
        .select("id,email,role,created_at,expires_at,invited_by")
        .eq("invitation_type", "branch_staff").eq("business_id", branch.business_id).eq("branch_id", branchId)
        .not("delivery_confirmed_at", "is", null).is("accepted_at", null).is("revoked_at", null).gt("expires_at", new Date().toISOString())
        .order("created_at", { ascending: false }).limit(100);
      if (branchManager && !platform && !businessAdmin) query = query.eq("role", "staff");
      const { data, error } = await query;
      if (error) return json(503, { error: "تعذر تحميل دعوات الفرع." }, origin);
      return json(200, { success: true, invitations: data ?? [] }, origin);
    }

    if (action === "list_members") {
      const branchId = typeof body.branch_id === "string" ? body.branch_id : "";
      if (!/^[0-9a-f-]{36}$/i.test(branchId)) return json(400, { error: "فرع غير صالح." }, origin);
      const { data: branch, error: branchError } = await admin.from("branches")
        .select("id,business_id,is_active").eq("id", branchId).maybeSingle();
      if (branchError || !branch || !branch.is_active) return json(404, { error: "الفرع غير موجود أو غير نشط." }, origin);
      const [bm, manager] = await Promise.all([
        admin.from("business_members").select("role").eq("business_id", branch.business_id)
          .eq("user_id", caller.id).eq("is_active", true).maybeSingle(),
        admin.from("branch_members").select("role").eq("business_id", branch.business_id)
          .eq("branch_id", branchId).eq("user_id", caller.id).eq("is_active", true).maybeSingle(),
      ]);
      if (bm.error || manager.error) return json(503, { error: "تعذر التحقق من صلاحيات الفرع." }, origin);
      const businessAdmin = ["owner", "admin"].includes(bm.data?.role ?? "");
      const branchManager = manager.data?.role === "manager";
      if (!platform && !businessAdmin && !branchManager) return json(403, { error: "ليس لديك صلاحية عرض فريق هذا الفرع." }, origin);
      let membersQuery = admin.from("branch_members")
        .select("branch_id,user_id,role,is_active,created_at")
        .eq("business_id", branch.business_id).eq("branch_id", branchId)
        .order("created_at", { ascending: true });
      if (branchManager && !platform && !businessAdmin) membersQuery = membersQuery.eq("role", "staff");
      const { data: members, error: membersError } = await membersQuery;
      if (membersError) return json(503, { error: "تعذر تحميل أعضاء الفرع." }, origin);
      const enriched = await Promise.all((members ?? []).map(async (member) => {
        const { data: userResult, error: userError } = await admin.auth.admin.getUserById(member.user_id);
        if (userError || !userResult.user) {
          return { ...member, email: null, display_name: "حساب موظف" };
        }
        const user = userResult.user;
        const metadata = user.user_metadata ?? {};
        const displayName = [metadata.full_name, metadata.name, metadata.display_name]
          .find((value) => typeof value === "string" && value.trim()) as string | undefined;
        return {
          ...member,
          email: user.email ?? null,
          display_name: displayName?.trim() || user.email || "حساب موظف",
        };
      }));
      return json(200, { success: true, members: enriched }, origin);
    }

    if (action === "revoke") {
      const invitationId = typeof body.invitation_id === "string" ? body.invitation_id : "";
      if (!/^[0-9a-f-]{36}$/i.test(invitationId)) return json(400, { error: "دعوة غير صالحة." }, origin);
      const { data: revoked, error } = await admin.rpc("wafy_revoke_pending_invitation", {
        p_invitation_id: invitationId,
        p_actor_id: caller.id,
      });
      if (error) {
        const message = error.message?.includes("ليس لديك صلاحية")
          ? "ليس لديك صلاحية إلغاء هذه الدعوة."
          : "تعذر إلغاء الدعوة بأمان.";
        return json(error.message?.includes("ليس لديك صلاحية") ? 403 : 503, { error: message }, origin);
      }
      if (revoked !== true) return json(409, { error: "الدعوة لم تعد معلقة أو انتهت صلاحيتها." }, origin);
      return json(200, { success: true, revoked: true }, origin);
    }
    return json(400, { error: "إجراء غير معروف." }, origin);
  } catch (error) {
    return json(503, { error: error instanceof Error ? error.message : "تعذر تنفيذ الطلب." }, origin);
  }
});
