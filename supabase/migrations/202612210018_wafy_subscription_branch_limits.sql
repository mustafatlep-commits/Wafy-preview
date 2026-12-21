alter table public.plans
  add column if not exists max_branches integer not null default 1;

alter table public.plans
  drop constraint if exists plans_max_branches_check;
alter table public.plans
  add constraint plans_max_branches_check check (max_branches between 1 and 100);

update public.plans
set name = 'WAFY Start',
    price = 299,
    duration_days = 30,
    max_branches = 1
where id = '4ae26f41-a734-4404-bb2c-7fbb0f9f3bd2'::uuid;

insert into public.plans (name, price, duration_days, is_active, max_branches)
select 'WAFY Growth', 600, 30, true, 3
where not exists (
  select 1 from public.plans where name = 'WAFY Growth'
);

create index if not exists idx_branches_business_active
  on public.branches (business_id)
  where is_active = true;

create or replace function public.wafy_enforce_branch_plan_limit()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_limit integer := 1;
  v_active_count integer := 0;
begin
  if new.is_active then
    perform pg_advisory_xact_lock(hashtextextended(new.business_id::text, 0));

    select coalesce(p.max_branches, 1)
      into v_limit
    from public.subscriptions s
    left join public.plans p on p.id = s.plan_id
    where s.business_id = new.business_id
      and s.status in ('active', 'trial')
    order by case when s.status = 'active' then 0 else 1 end,
             s.created_at desc
    limit 1;

    v_limit := coalesce(v_limit, 1);

    select count(*)::integer
      into v_active_count
    from public.branches b
    where b.business_id = new.business_id
      and b.is_active = true
      and (tg_op <> 'UPDATE' or b.id <> new.id);

    if v_active_count >= v_limit then
      raise exception 'branch_limit_reached: باقتك تسمح بإنشاء % فرع نشط فقط. تواصل مع إدارة WAFY لترقية الباقة.', v_limit
        using errcode = 'check_violation';
    end if;
  end if;

  return new;
end;
$$;

drop trigger if exists wafy_branch_plan_limit on public.branches;
create trigger wafy_branch_plan_limit
before insert or update of is_active, business_id
on public.branches
for each row
execute function public.wafy_enforce_branch_plan_limit();

create or replace function public.wafy_enforce_subscription_branch_limit()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_limit integer := 1;
  v_active_count integer := 0;
begin
  if new.status in ('active', 'trial') then
    perform pg_advisory_xact_lock(hashtextextended(new.business_id::text, 0));

    select coalesce(max_branches, 1)
      into v_limit
    from public.plans
    where id = new.plan_id;

    v_limit := coalesce(v_limit, 1);

    select count(*)::integer
      into v_active_count
    from public.branches
    where business_id = new.business_id
      and is_active = true;

    if v_active_count > v_limit then
      raise exception 'branch_limit_downgrade_blocked: النشاط لديه % فروع نشطة، والباقة المختارة تسمح بـ % فقط. أوقف الفروع الزائدة أولاً.', v_active_count, v_limit
        using errcode = 'check_violation';
    end if;
  end if;

  return new;
end;
$$;

drop trigger if exists wafy_subscription_branch_limit on public.subscriptions;
create trigger wafy_subscription_branch_limit
before insert or update of plan_id, status
on public.subscriptions
for each row
execute function public.wafy_enforce_subscription_branch_limit();

revoke all on function public.wafy_enforce_branch_plan_limit() from public, anon, authenticated;
revoke all on function public.wafy_enforce_subscription_branch_limit() from public, anon, authenticated;
