-- Non-destructive production smoke test. The only insert is a randomly named test
-- block for an impossible/example address, inside this rolled-back transaction.
-- No real account is created, banned, unbanned or deleted; no PII is output.
begin;
do $$
declare
  owner_id uuid;
  other_id uuid;
  owner_email text;
  candidate record;
  fake_email text := 'kontur-test-'||pg_catalog.gen_random_uuid()::text||'@example.invalid';
  hook_result jsonb;
  got jsonb;
  action_name text;
  rejected boolean;
begin
  if pg_catalog.has_function_privilege('anon','public.kontur_admin_accounts_v1()','EXECUTE')
     or pg_catalog.has_function_privilege('anon','public.kontur_admin_account_action_v1(text,uuid,text)','EXECUTE')
     or pg_catalog.has_function_privilege('anon','public.kontur_activity_ping_v1()','EXECUTE')
     or pg_catalog.has_function_privilege('authenticated','public.kontur_before_user_created_v1(jsonb)','EXECUTE')
     or not pg_catalog.has_function_privilege('supabase_auth_admin','public.kontur_before_user_created_v1(jsonb)','EXECUTE') then
    raise exception 'Function permissions incorrect';
  end if;
  if pg_catalog.has_table_privilege('anon','kontur_private.account_activity_v1','SELECT')
     or pg_catalog.has_table_privilege('authenticated','kontur_private.account_activity_v1','SELECT')
     or pg_catalog.has_table_privilege('authenticated','kontur_private.account_admin_log_v1','SELECT')
     or pg_catalog.has_table_privilege('authenticated','kontur_private.email_blocks_v1','INSERT') then
    raise exception 'Private account tables are directly accessible';
  end if;
  -- Signup hook unit check only; fake address is never used for real signup.
  insert into kontur_private.email_blocks_v1(email,blocked_by)
    values(fake_email,pg_catalog.gen_random_uuid());
  hook_result:=public.kontur_before_user_created_v1(jsonb_build_object('user',jsonb_build_object('email',pg_catalog.upper(fake_email))));
  if hook_result#>>'{error,http_code}' is distinct from '403' then raise exception 'Hook failed to reject blocked email'; end if;
  hook_result:=public.kontur_before_user_created_v1(jsonb_build_object('user',jsonb_build_object('email','other-'||fake_email)));
  if hook_result is distinct from '{}'::jsonb then raise exception 'Hook failed to allow unblocked email'; end if;
  -- Simulated unauthenticated request, regardless of SQL editor privileges.
  perform pg_catalog.set_config('request.jwt.claim.sub','',true);
  perform pg_catalog.set_config('request.jwt.claims','{}',true);
  rejected:=false;
  begin
    perform public.kontur_admin_accounts_v1();
  exception when others then
    if sqlerrm not in ('CONFIRMED_ACCOUNT_REQUIRED','INVITE_REQUIRED','KONTUR_OWNER_REQUIRED') then raise; end if;
    rejected:=true;
  end;
  if not rejected then raise exception 'Anonymous directory unexpectedly allowed'; end if;
  -- Discover the configured owner through the same verified private gate. This works
  -- with both an earlier deployed owner gate and the private config template; no address is embedded.
  for candidate in
    select u.id, p.email
    from auth.users u join kontur_private.people p
      on p.email=pg_catalog.lower(pg_catalog.btrim(u.email)) and (p.user_id=u.id or p.user_id is null)
    where p.role='admin' and p.active and u.email_confirmed_at is not null and u.deleted_at is null
      and (u.banned_until is null or u.banned_until<=pg_catalog.now())
  loop
    perform pg_catalog.set_config('request.jwt.claim.sub',candidate.id::text,true);
    perform pg_catalog.set_config('request.jwt.claims',jsonb_build_object('sub',candidate.id,'role','authenticated')::text,true);
    begin
      perform kontur_private.require_owner_v1();
      owner_id:=candidate.id; owner_email:=candidate.email; exit;
    exception when others then
      if sqlerrm not in ('KONTUR_OWNER_REQUIRED','INVITE_REQUIRED','CONFIRMED_ACCOUNT_REQUIRED','KONTUR_ACCOUNT_BLOCKED','KONTUR_EMAIL_BLOCKED') then raise; end if;
    end;
  end loop;
  select u.id into other_id
  from auth.users u join kontur_private.people p
    on p.email=pg_catalog.lower(pg_catalog.btrim(u.email)) and (p.user_id=u.id or p.user_id is null)
   where u.email_confirmed_at is not null and u.deleted_at is null and p.active
     and (owner_id is null or u.id<>owner_id)
     and (u.banned_until is null or u.banned_until<=pg_catalog.now())
     and not exists(select 1 from kontur_private.account_blocks_v1 a where a.user_id=u.id)
     and not exists(select 1 from kontur_private.email_blocks_v1 e where e.email=p.email) limit 1;
  if other_id is not null then
    perform pg_catalog.set_config('request.jwt.claim.sub',other_id::text,true);
    perform pg_catalog.set_config('request.jwt.claims',jsonb_build_object('sub',other_id,'role','authenticated')::text,true);
    got:=public.kontur_board_layout();
    if got#>>'{actor,can_manage_accounts}' is distinct from 'false' then raise exception 'Nonowner board capability unexpectedly enabled'; end if;
    rejected:=false;
    begin perform public.kontur_admin_accounts_v1();
    exception when others then
      if sqlerrm is distinct from 'KONTUR_OWNER_REQUIRED' then raise; end if;
      rejected:=true;
    end;
    if not rejected then raise exception 'Nonowner directory unexpectedly allowed'; end if;
    rejected:=false;
    begin perform public.kontur_admin_account_action_v1('unblock_email',null,fake_email);
    exception when others then
      if sqlerrm is distinct from 'KONTUR_OWNER_REQUIRED' then raise; end if;
      rejected:=true;
    end;
    if not rejected then raise exception 'Nonowner action unexpectedly allowed'; end if;
  else
    raise notice 'No confirmed nonowner active account available; member gate checked in staging/mock only.';
  end if;
  if owner_id is not null then
    perform pg_catalog.set_config('request.jwt.claim.sub',owner_id::text,true);
    perform pg_catalog.set_config('request.jwt.claims',jsonb_build_object('sub',owner_id,'role','authenticated')::text,true);
    got:=public.kontur_board_layout();
    if got#>>'{actor,can_manage_accounts}' is distinct from 'true' then raise exception 'Owner board capability missing'; end if;
    got:=public.kontur_admin_accounts_v1();
    if jsonb_typeof(got->'users') is distinct from 'array' or not (got ? 'server_time') then
      raise exception 'Owner directory response malformed';
    end if;
    foreach action_name in array array['block_account','unblock_account','delete_account','block_email','unblock_email','delete_email'] loop
      rejected:=false;
      begin perform public.kontur_admin_account_action_v1(action_name,owner_id,owner_email);
      exception when others then
        if sqlerrm is distinct from 'KONTUR_OWNER_PROTECTED' then raise; end if;
        rejected:=true;
      end;
      if not rejected then raise exception 'Protected owner operation unexpectedly allowed: %',action_name; end if;
    end loop;
    perform public.kontur_activity_ping_v1();
  else
    raise notice 'No confirmed owner Auth account bound; owner flow must be checked after first confirmed login.';
  end if;
  raise notice 'Kontur account smoke checks passed; no account changes committed.';
end $$;
rollback;
