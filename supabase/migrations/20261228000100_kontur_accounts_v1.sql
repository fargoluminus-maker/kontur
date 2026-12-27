-- Контур — Фатуи: owner-only account administration (v1).
-- Existing kontur_private.people identities and task ownership are preserved.
-- Run in the existing kontur-team database. No real accounts are changed by installation.
begin;

alter table kontur_private.people add column if not exists invite_removed_at timestamptz;

-- Deployment: after BEGIN and before this section, set the owner's verified email
-- with SET LOCAL kontur.owner_email='...'; never commit that address to this file.
-- Existing configuration is not silently changed. The template fails closed if missing.
create table if not exists kontur_private.owner_config_v1 (
    singleton boolean primary key default true check (singleton),
    email text not null check (email=pg_catalog.lower(pg_catalog.btrim(email)))
);
alter table kontur_private.owner_config_v1 enable row level security;
revoke all on kontur_private.owner_config_v1 from public, anon, authenticated;
do $owner_config$
declare configured text := nullif(pg_catalog.lower(pg_catalog.btrim(pg_catalog.current_setting('kontur.owner_email',true))),'');
begin
    if configured is not null then
        if not exists(
            select 1 from auth.users u join kontur_private.people p
              on p.email=pg_catalog.lower(pg_catalog.btrim(u.email))
             and (p.user_id=u.id or p.user_id is null)
            where p.email=configured and p.role='admin' and p.active
              and u.email_confirmed_at is not null and u.deleted_at is null
        ) then raise exception 'KONTUR_OWNER_CONFIGURATION_NOT_VERIFIED'; end if;
        insert into kontur_private.owner_config_v1(singleton,email) values(true,configured)
          on conflict(singleton) do nothing;
        if not exists(select 1 from kontur_private.owner_config_v1 where singleton and email=configured) then
            raise exception 'KONTUR_OWNER_CONFIGURATION_CONFLICT';
        end if;
    end if;
    if not exists(select 1 from kontur_private.owner_config_v1 where singleton) then
        raise exception 'KONTUR_OWNER_CONFIGURATION_REQUIRED';
    end if;
end $owner_config$;

create table if not exists kontur_private.account_blocks_v1 (
    user_id uuid primary key,
    blocked_at timestamptz not null default pg_catalog.now(),
    blocked_by uuid not null
);
create table if not exists kontur_private.email_blocks_v1 (
    email text primary key check (email = pg_catalog.lower(pg_catalog.btrim(email)) and pg_catalog.length(email) between 3 and 320),
    blocked_at timestamptz not null default pg_catalog.now(),
    blocked_by uuid not null
);
-- Keep track of only the bans this app imposed. Never overwrite an independent Auth ban on unblock.
create table if not exists kontur_private.auth_ban_shadow_v1 (
    user_id uuid primary key,
    previous_until timestamptz,
    applied_until timestamptz not null
);
create table if not exists kontur_private.account_activity_v1 (
    user_id uuid primary key,
    last_seen_at timestamptz not null
);
create table if not exists kontur_private.account_admin_log_v1 (
    id bigint generated always as identity primary key,
    actor_id uuid not null,
    target_user_id uuid,
    email text,
    action text not null,
    created_at timestamptz not null default pg_catalog.now()
);
alter table kontur_private.account_blocks_v1 enable row level security;
alter table kontur_private.email_blocks_v1 enable row level security;
alter table kontur_private.auth_ban_shadow_v1 enable row level security;
alter table kontur_private.account_activity_v1 enable row level security;
alter table kontur_private.account_admin_log_v1 enable row level security;
revoke all on kontur_private.account_blocks_v1, kontur_private.email_blocks_v1,
    kontur_private.auth_ban_shadow_v1, kontur_private.account_activity_v1,
    kontur_private.account_admin_log_v1 from public, anon, authenticated;

-- Existing admin invitation form can explicitly re-enable an archived invite.
-- It cannot override either of the separate bans.
create or replace function kontur_private.reinvite_marker_v1()
returns trigger language plpgsql set search_path = '' as $$
begin
    if new.active then new.invite_removed_at := null; end if;
    return new;
end $$;
revoke all on function kontur_private.reinvite_marker_v1() from public, anon, authenticated;
drop trigger if exists kontur_reinvite_marker_v1 on kontur_private.people;
create trigger kontur_reinvite_marker_v1 before insert or update of active on kontur_private.people
for each row execute function kontur_private.reinvite_marker_v1();

-- The existing central actor gate used by ordinary Kontur RPCs.
-- Preserve original confirmed-email/allowlist binding and additionally check a live ban on every request.
create or replace function kontur_private.actor()
returns kontur_private.people language plpgsql set search_path = '' as $$
declare
    who uuid := auth.uid();
    verified text;
    auth_banned_until timestamptz;
    p kontur_private.people;
begin
    select pg_catalog.lower(pg_catalog.btrim(u.email)), u.banned_until
      into verified, auth_banned_until
      from auth.users u
     where u.id = who and u.email_confirmed_at is not null and u.deleted_at is null;
    if verified is null then raise exception 'CONFIRMED_ACCOUNT_REQUIRED'; end if;
    if exists (select 1 from kontur_private.account_blocks_v1 a where a.user_id = who)
       or auth_banned_until > pg_catalog.now() then
        raise exception 'KONTUR_ACCOUNT_BLOCKED' using errcode='42501';
    end if;
    if exists (select 1 from kontur_private.email_blocks_v1 b where b.email = verified) then
        raise exception 'KONTUR_EMAIL_BLOCKED' using errcode='42501';
    end if;
    update kontur_private.people set user_id=who where email=verified and user_id is null and active;
    select * into p from kontur_private.people x where x.user_id=who and x.email=verified and x.active;
    if not found then raise exception 'INVITE_REQUIRED'; end if;
    return p;
end $$;

create or replace function kontur_private.require_owner_v1()
returns kontur_private.people language plpgsql set search_path = '' as $$
declare p kontur_private.people;
begin
    p := kontur_private.actor();
    if p.role is distinct from 'admin'
       or pg_catalog.lower(pg_catalog.btrim(p.email)) is distinct from (select o.email from kontur_private.owner_config_v1 o where o.singleton)
       or p.user_id is distinct from auth.uid() then
        raise exception 'KONTUR_OWNER_REQUIRED' using errcode='42501';
    end if;
    return p;
end $$;
revoke all on function kontur_private.require_owner_v1() from public, anon, authenticated;

-- Update Auth's ban over and above the board gate. A fixed far-future timestamp avoids
-- infinity timestamp compatibility issues; the private block remains until explicit unblock.
-- Only this app's own ban is reverted. A pre-existing or subsequently independent ban is preserved.
create or replace function kontur_private.reconcile_auth_ban_v1(target uuid)
returns void language plpgsql set search_path = '' as $$
declare
    address text;
    current_until timestamptz;
    shadow kontur_private.auth_ban_shadow_v1;
    have_shadow boolean;
    needs_ban boolean;
    force_until timestamptz := '2199-12-31 23:59:59+00'::timestamptz;
    next_until timestamptz;
begin
    select pg_catalog.lower(pg_catalog.btrim(u.email)),u.banned_until
      into address,current_until from auth.users u where u.id=target for update;
    if not found then
        delete from kontur_private.auth_ban_shadow_v1 where user_id=target;
        return;
    end if;
    select * into shadow from kontur_private.auth_ban_shadow_v1 where user_id=target for update;
    have_shadow := found;
    needs_ban := exists(select 1 from kontur_private.account_blocks_v1 where user_id=target)
              or exists(select 1 from kontur_private.email_blocks_v1 where email=address);
    if needs_ban then
        next_until := greatest(current_until,force_until);
        if not have_shadow then
            insert into kontur_private.auth_ban_shadow_v1(user_id,previous_until,applied_until)
                values(target,current_until,next_until);
        else
            update kontur_private.auth_ban_shadow_v1
               set previous_until=case when current_until is distinct from shadow.applied_until
                                        then current_until else shadow.previous_until end,
                   applied_until=next_until
             where user_id=target;
        end if;
        if current_until is distinct from next_until then
            update auth.users set banned_until=next_until,updated_at=pg_catalog.now() where id=target;
        end if;
    elsif have_shadow then
        if current_until is not distinct from shadow.applied_until then
            update auth.users set banned_until=shadow.previous_until,updated_at=pg_catalog.now() where id=target;
        end if;
        delete from kontur_private.auth_ban_shadow_v1 where user_id=target;
    end if;
end $$;
revoke all on function kontur_private.reconcile_auth_ban_v1(uuid) from public, anon, authenticated;

-- Server clock, no client-controlled timestamps. A visible tab sends a lightweight heartbeat.
create or replace function public.kontur_activity_ping_v1()
returns void language plpgsql security definer set search_path = '' as $$
declare p kontur_private.people; seen_at timestamptz := pg_catalog.now();
begin
    p:=kontur_private.actor();
    insert into kontur_private.account_activity_v1(user_id,last_seen_at)
    values(p.user_id,seen_at) on conflict (user_id) do update
        set last_seen_at=excluded.last_seen_at
        where kontur_private.account_activity_v1.last_seen_at < excluded.last_seen_at - interval '30 seconds';
end $$;
revoke all on function public.kontur_activity_ping_v1() from public, anon, authenticated;
grant execute on function public.kontur_activity_ping_v1() to authenticated;

-- Minimal owner-only directory: no passwords, hashes, identity metadata, tokens or session IDs.
-- Registered accounts are counted from Auth, not the existing allowlist's "joined" marker.
create or replace function public.kontur_admin_accounts_v1()
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
    p kontur_private.people;
    result jsonb;
    seen_now timestamptz := pg_catalog.now();
begin
    p := kontur_private.require_owner_v1();
    with auth_rows as (
        select
            pg_catalog.lower(pg_catalog.btrim(u.email)) as email,
            u.id as user_id, u.created_at as registered_at, u.email_confirmed_at as confirmed_at,
            u.last_sign_in_at, aa.last_seen_at,
            coalesce(person.email=pg_catalog.lower(pg_catalog.btrim(u.email)) and person.invite_removed_at is null,false) as invited,
            coalesce(person.active and person.invite_removed_at is null and person.email=pg_catalog.lower(pg_catalog.btrim(u.email))
                     and (person.user_id is null or person.user_id=u.id),false) as allowed_active,
            person.role,
            coalesce(person.email=pg_catalog.lower(pg_catalog.btrim(u.email)) and person.user_id is not null and person.user_id<>u.id,false) as identity_conflict,
            ab.user_id is not null as account_blocked,
            eb.email is not null as email_blocked,
            coalesce(u.banned_until>seen_now,false) as auth_banned
        from auth.users u
        left join lateral (
            select pp.* from kontur_private.people pp
            where pp.user_id=u.id or pp.email=pg_catalog.lower(pg_catalog.btrim(u.email))
            order by (pp.user_id=u.id) desc nulls last limit 1
        ) person on true
        left join kontur_private.account_activity_v1 aa on aa.user_id=u.id
        left join kontur_private.account_blocks_v1 ab on ab.user_id=u.id
        left join kontur_private.email_blocks_v1 eb on eb.email=pg_catalog.lower(pg_catalog.btrim(u.email))
        where u.deleted_at is null
    ), pending_emails as (
        select pp.email from kontur_private.people pp where pp.invite_removed_at is null
        union
        select eb.email from kontur_private.email_blocks_v1 eb
    ), email_rows as (
        select
            pe.email, null::uuid as user_id, null::timestamptz as registered_at,
            null::timestamptz as confirmed_at, null::timestamptz as last_sign_in_at, null::timestamptz as last_seen_at,
            pp.email is not null and pp.invite_removed_at is null as invited,
            coalesce(pp.active and pp.invite_removed_at is null,false) as allowed_active,
            pp.role,
            false as identity_conflict,
            false as account_blocked,
            eb.email is not null as email_blocked,
            false as auth_banned
        from pending_emails pe
        left join kontur_private.people pp on pp.email=pe.email
        left join kontur_private.email_blocks_v1 eb on eb.email=pe.email
        where not exists(select 1 from auth_rows ar where ar.email=pe.email)
    ), all_rows as (
        select * from auth_rows union all select * from email_rows
    ), prepared as (
        select a.*, coalesce(a.allowed_active and a.confirmed_at is not null and
            not a.account_blocked and not a.email_blocked and not a.auth_banned and
            a.last_seen_at>seen_now-interval '3 minutes',false) as active_recently
        from all_rows a
    )
    select coalesce(jsonb_agg(to_jsonb(q) order by q.email nulls last,q.user_id),'[]'::jsonb)
      into result from prepared q;
    return jsonb_build_object('users',result,'server_time',seen_now);
end $$;
revoke all on function public.kontur_admin_accounts_v1() from public, anon, authenticated;
grant execute on function public.kontur_admin_accounts_v1() to authenticated;

-- Actions are serialized to avoid overlapping email/account bans racing each other.
-- Deleting an account is explicit and actually removes Auth's row; bound people identity and tasks remain.
create or replace function public.kontur_admin_account_action_v1(
    action_in text, user_id_in uuid default null, email_in text default null
)
returns void language plpgsql security definer set search_path = '' as $$
declare
    owner_person kontur_private.people;
    address text := pg_catalog.lower(pg_catalog.btrim(email_in));
    target_email text;
    affected uuid;
    member_row kontur_private.people;
    owns_storage boolean := false;
begin
    owner_person := kontur_private.require_owner_v1();
    perform pg_catalog.pg_advisory_xact_lock(81742,1);
    if action_in is null or action_in not in ('block_account','unblock_account','block_email','unblock_email','delete_account','delete_email') then
        raise exception 'KONTUR_INVALID_ACTION';
    end if;
    if action_in in ('block_account','unblock_account','delete_account') then
        select pg_catalog.lower(pg_catalog.btrim(u.email)) into target_email
        from auth.users u where u.id=user_id_in and u.deleted_at is null for update;
        if not found then raise exception 'KONTUR_ACCOUNT_NOT_FOUND'; end if;
        if address is not null and target_email is distinct from address then
            raise exception 'KONTUR_ACCOUNT_NOT_FOUND';
        end if;
        address := target_email;
        if user_id_in=owner_person.user_id or address=pg_catalog.lower(owner_person.email) then
            raise exception 'KONTUR_OWNER_PROTECTED' using errcode='42501';
        end if;
        if action_in='block_account' then
            insert into kontur_private.account_blocks_v1(user_id,blocked_by)
                values(user_id_in,owner_person.user_id) on conflict(user_id) do nothing;
            perform kontur_private.reconcile_auth_ban_v1(user_id_in);
        elsif action_in='unblock_account' then
            delete from kontur_private.account_blocks_v1 where user_id=user_id_in;
            perform kontur_private.reconcile_auth_ban_v1(user_id_in);
        else
            -- Future schema changes must never silently cause related app rows to be removed or rewritten.
            if exists (
                select 1 from pg_catalog.pg_constraint c
                join pg_catalog.pg_class t on t.oid=c.conrelid
                join pg_catalog.pg_namespace n on n.oid=t.relnamespace
                where c.contype='f' and c.confrelid='auth.users'::pg_catalog.regclass
                    and n.nspname<>'auth' and c.confdeltype in ('c','n','d')
            ) then raise exception 'KONTUR_ACCOUNT_HAS_REFERENCES'; end if;
            -- Refuse account deletion rather than orphaning or deleting Storage assets.
            if pg_catalog.to_regclass('storage.objects') is not null then
                if exists(select 1 from pg_catalog.pg_attribute a where a.attrelid=pg_catalog.to_regclass('storage.objects') and a.attname='owner_id' and not a.attisdropped) then
                    execute 'select exists(select 1 from storage.objects where owner_id::text=$1::text)' into owns_storage using user_id_in;
                elsif exists(select 1 from pg_catalog.pg_attribute a where a.attrelid=pg_catalog.to_regclass('storage.objects') and a.attname='owner' and not a.attisdropped) then
                    execute 'select exists(select 1 from storage.objects where owner::text=$1::text)' into owns_storage using user_id_in;
                end if;
            end if;
            if owns_storage then raise exception 'KONTUR_ACCOUNT_HAS_REFERENCES'; end if;
            -- Keep the identity that task.owner_id references. Do not auto-bind it to a future new account.
            update kontur_private.people
               set active=false,invite_removed_at=coalesce(invite_removed_at,pg_catalog.now())
             where user_id=user_id_in or (user_id is null and email=address);
            delete from kontur_private.account_activity_v1 where user_id=user_id_in;
            delete from kontur_private.account_blocks_v1 where user_id=user_id_in;
            delete from kontur_private.auth_ban_shadow_v1 where user_id=user_id_in;
            delete from auth.users where id=user_id_in;
            if not found then raise exception 'KONTUR_ACCOUNT_NOT_FOUND'; end if;
        end if;
    else
        if address is null or pg_catalog.length(address)>320 or address !~ '^[^[:space:]@]+@[^[:space:]@]+[.][^[:space:]@]+$' then
            raise exception 'KONTUR_INVALID_EMAIL';
        end if;
        if address=pg_catalog.lower(owner_person.email) then
            raise exception 'KONTUR_OWNER_PROTECTED' using errcode='42501';
        end if;
        if action_in='block_email' then
            insert into kontur_private.email_blocks_v1(email,blocked_by)
                values(address,owner_person.user_id) on conflict(email) do nothing;
            for affected in select u.id from auth.users u
                where pg_catalog.lower(pg_catalog.btrim(u.email))=address and u.deleted_at is null loop
                perform kontur_private.reconcile_auth_ban_v1(affected);
            end loop;
        elsif action_in='unblock_email' then
            delete from kontur_private.email_blocks_v1 where email=address;
            -- Reconcile every own shadow, including a user whose email may have changed.
            for affected in
                select u.id from auth.users u where pg_catalog.lower(pg_catalog.btrim(u.email))=address and u.deleted_at is null
                union select b.user_id from kontur_private.auth_ban_shadow_v1 b
            loop perform kontur_private.reconcile_auth_ban_v1(affected); end loop;
        else
            select * into member_row from kontur_private.people where email=address and invite_removed_at is null for update;
            if not found then raise exception 'KONTUR_INVITE_NOT_FOUND'; end if;
            if member_row.user_id is null then
                delete from kontur_private.people where email=address;
            else
                -- The historical person row is necessary for existing task owners; revoke the invite without cascading data.
                update kontur_private.people set active=false,invite_removed_at=pg_catalog.now() where email=address;
            end if;
        end if;
    end if;
    insert into kontur_private.account_admin_log_v1(actor_id,target_user_id,email,action)
        values(owner_person.user_id,case when action_in in ('block_account','unblock_account','delete_account') then user_id_in else null end,address,action_in);
exception
    when foreign_key_violation then
        if action_in='delete_email' then raise exception 'KONTUR_INVITE_HAS_REFERENCES'; end if;
        if action_in='delete_account' then raise exception 'KONTUR_ACCOUNT_HAS_REFERENCES'; end if;
        raise;
end $$;
revoke all on function public.kontur_admin_account_action_v1(text,uuid,text) from public, anon, authenticated;
grant execute on function public.kontur_admin_account_action_v1(text,uuid,text) to authenticated;

-- Configure this exact Postgres hook in Supabase Authentication > Hooks > Before User Created.
-- Until enabled, banned addresses cannot enter the board; enabling also rejects Auth signup itself.
create or replace function public.kontur_before_user_created_v1(event jsonb)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare address text:=pg_catalog.lower(pg_catalog.btrim(event->'user'->>'email'));
begin
    if address is not null and exists(select 1 from kontur_private.email_blocks_v1 where email=address) then
        return jsonb_build_object('error',jsonb_build_object('http_code',403,'message','KONTUR_EMAIL_BLOCKED'));
    end if;
    return '{}'::jsonb;
end $$;
revoke all on function public.kontur_before_user_created_v1(jsonb) from public, anon, authenticated;
grant usage on schema public to supabase_auth_admin;
grant execute on function public.kontur_before_user_created_v1(jsonb) to supabase_auth_admin;

-- Board payload adds a server-authorized UI capability, without publishing the owner's email or changing task data.
create or replace function kontur_private.can_manage_accounts_v1()
returns boolean language plpgsql set search_path = '' as $
begin
    perform kontur_private.require_owner_v1();
    return true;
exception when insufficient_privilege then
    return false;
end $;
revoke all on function kontur_private.can_manage_accounts_v1() from public, anon, authenticated;

-- Guard the existing layout routine: replace only the exact return statement from
-- the supported layout version, preserve attributes/body/grants, and fail on unknown code.
do $capability_patch$
declare
    definition text := pg_catalog.pg_get_functiondef('public.kontur_board_layout()'::pg_catalog.regprocedure);
    old_return text := 'return b||jsonb_build_object(''tasks'',rows,''sections'',folders);';
    new_return text := 'return jsonb_set(b,''{actor,can_manage_accounts}'',to_jsonb(kontur_private.can_manage_accounts_v1()),true)||jsonb_build_object(''tasks'',rows,''sections'',folders);';
begin
    if pg_catalog.length(definition)-pg_catalog.length(pg_catalog.replace(definition,new_return,''))=pg_catalog.length(new_return) then
        return;
    end if;
    if pg_catalog.length(definition)-pg_catalog.length(pg_catalog.replace(definition,old_return,''))<>pg_catalog.length(old_return) then
        raise exception 'KONTUR_LAYOUT_CAPABILITY_PATCH_REQUIRES_REVIEW';
    end if;
    execute pg_catalog.replace(definition,old_return,new_return);
end $capability_patch$;
notify pgrst, 'reload schema';
commit;
